import express from 'express';
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { expect, it, vi } from 'vitest';
import type { PluginContext, PluginFetchInit } from '@termix-ssh/plugin-sdk/backend';
import { parseManifest } from '@termix-ssh/plugin-sdk/manifest';
import { sandboxContext } from '@termix-ssh/plugin-sdk/testing';
import manifest from '../../manifest.json';
import { mountRoutes } from '../../src/backend/index';

it('connects mounted routes through the real API client and Termix outbound transport', async () => {
  const servers: Server[] = [];
  const start = async (app: ReturnType<typeof express>) => {
    const server = createServer(app); servers.push(server);
    await new Promise<void>((resolve, reject) => { server.once('error', reject); server.listen(0, '127.0.0.1', resolve); });
    return `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  };
  let dispose: (() => Promise<void>) | undefined;
  try {
    const upstream = express(); upstream.use(express.json());
    const sessionHeader = vi.fn();
    upstream.post('/api/auth', (req, res) => {
      expect(req.body).toEqual({ password: 'app-password' });
      res.json({ session: { valid: true, sid: 'server-only-sid', totp: false } });
    });
    upstream.delete('/api/auth', (_req, res) => res.status(204).end());
    upstream.use((req, res, next) => { sessionHeader(req.headers['x-ftl-sid']); if (req.headers['x-ftl-sid'] !== 'server-only-sid') res.status(401).json({ error: { key: 'unauthorized' } }); else next(); });
    upstream.get('/api/stats/summary', (_req, res) => res.json({ queries: { total: 42 }, clients: { active: 2 }, gravity: { domains_being_blocked: 99 } }));
    upstream.get('/api/dns/blocking', (_req, res) => res.json({ blocking: 'enabled', timer: null }));
    upstream.use((_req, res) => res.status(404).json({ error: { key: 'not_found' } }));
    const baseUrl = await start(upstream);
    const secrets = new Map<string, string>();
    const outbound = vi.fn((url: string, init: PluginFetchInit = {}) => fetch(url, { method: init.method, headers: init.headers, body: init.body, signal: init.signal, redirect: init.redirect }));
    const ctx = {
      currentActor: () => 'alice',
      hosts: { get: async () => ({ id: 1, ip: '127.0.0.1' }), checkAccess: async () => ({ hasAccess: true }) },
      settings: { getHost: async (_id: number, key: string) => ({ enabled: true, baseUrl }[key]) },
      secrets: { get: async (key: string) => secrets.get(key) ?? null, set: async (key: string, value: string) => { secrets.set(key, value); } },
      fetch: outbound,
    } as unknown as PluginContext;
    const app = express(); app.use(express.json());
    const router = express.Router(); dispose = mountRoutes(sandboxContext(ctx, parseManifest(manifest).manifest!), router); app.use(router);
    const origin = await start(app);
    const login = await fetch(`${origin}/hosts/1/login`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ password: 'app-password', remember: true }) });
    expect(await login.json()).toEqual({ ok: true });
    const response = await fetch(`${origin}/hosts/1/snapshot`);
    expect(response.status).toBe(200);
    const data = await response.json();
    expect(data.summary.queries.total).toBe(42);
    expect(data.warnings).toHaveLength(2);
    expect(JSON.stringify(data)).not.toContain('server-only-sid');
    expect(JSON.parse(secrets.get('host:1')!)).toEqual({ baseUrl: `${baseUrl}/api/`, password: 'app-password' });
    expect(sessionHeader).toHaveBeenCalledWith('server-only-sid');
    for (const [, init] of outbound.mock.calls) {
      expect(init.allowPrivateHosts).toEqual(['127.0.0.1']);
      expect(init.redirect).toBe('error');
      expect(init.signal).toBeInstanceOf(AbortSignal);
      expect(init.timeoutMs).toBe(15_000);
    }
  } finally {
    await dispose?.();
    await Promise.all(servers.map(server => new Promise<void>(resolve => { server.closeAllConnections(); server.close(() => resolve()); })));
  }
});
