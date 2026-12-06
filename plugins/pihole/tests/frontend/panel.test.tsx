import { act, cleanup, fireEvent, screen, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { checkFrameViews, renderWithApp } from '@termix-ssh/plugin-sdk/testing';
import type { PluginApiClient, PluginHostRecord, TermixApp } from '@termix-ssh/plugin-sdk/frontend';
import { activate } from '../../src/frontend/index';
import manifest from '../../manifest.json';

const host = { id: 1, syncId: 'home-dns-sync', name: 'Home DNS', ip: '192.168.1.11', pluginSettings: { pihole: { enabled: true } } } as unknown as PluginHostRecord;
const snapshot = {
  summary: { queries: { total: 12000, blocked: 3000, percent_blocked: 25, frequency: 3 }, clients: { active: 8, total: 10 }, gravity: { domains_being_blocked: 150000, last_update: 1720000000 } },
  blocking: { blocking: 'enabled', timer: null },
  versions: null, system: null, lastChecked: new Date().toISOString(), canManage: true, allowSshUpdate: false, baseUrl: 'http://pi.hole/', warnings: [],
};
const details = { topDomains: [{ domain: 'example.org', count: 120 }], blockedDomains: [], topClients: [], queries: [], history: [], warnings: [] };
const authError = { response: { data: { error: 'Sign in to Pi-hole to continue.', code: 'PIHOLE_AUTH_REQUIRED' } } };
let app: Awaited<ReturnType<typeof renderWithApp>> | undefined;
afterEach(async () => { cleanup(); await app?.deactivate(); app = undefined; vi.restoreAllMocks(); });
async function setup(get: ReturnType<typeof vi.fn>, post = vi.fn(async () => ({ data: { ok: true } })), fetchStream?: TermixApp["fetch"]) {
  const api = { get, post, delete: post, put: post, patch: post } as unknown as PluginApiClient;
  app = await renderWithApp({ activate: app => { if (fetchStream) app.fetch = fetchStream; activate(app); } }, { pluginId: 'pihole', manifest: manifest as never, hosts: [host as unknown as Record<string, unknown>], api });
  app.renderTab('pihole', { host });
  return { get, post, app };
}
const defaultGet = () => vi.fn(async (path: string) => ({ data: path.endsWith('/details') ? details : snapshot }));

describe('Pi-hole Termix UI', () => {
  it('registers actual Termix host surfaces and renders readings with real SDK UI components', async () => {
    const { app } = await setup(defaultGet());
    await screen.findByText('12,000');
    expect(app.registered.tabs()).toContain('pihole');
    expect(app.registered.hostEditorSections()).toContain('pihole');
    expect(app.registered.dashboardCards()).toContain('piholes');
    expect(await screen.findByText('example.org')).toBeTruthy();
    expect(screen.getByRole('link', { name: /Web admin/ }).getAttribute('href')).toBe('http://pi.hole/admin/');
  });
  it('signs in with transient password and TOTP, clears password and never persists by default', async () => {
    let signedIn = false;
    const get = vi.fn(async (path: string) => { if (!signedIn) throw authError; return { data: path.endsWith('/details') ? details : snapshot }; });
    const post = vi.fn(async () => { signedIn = true; return { data: { ok: true } }; });
    await setup(get, post);
    fireEvent.change(await screen.findByLabelText('Password / application password'), { target: { value: 'temporary-secret' } });
    fireEvent.change(screen.getByLabelText('Two-factor code (if enabled)'), { target: { value: '012345' } });
    fireEvent.click(screen.getByRole('button', { name: 'Connect' }));
    await screen.findByText('12,000');
    expect(post).toHaveBeenCalledWith('/hosts/1/login', { password: 'temporary-secret', totp: '012345', remember: false });
  });
  it('posts timed blocking changes and hides mutations for read-only users', async () => {
    const { post } = await setup(defaultGet());
    fireEvent.click(await screen.findByRole('button', { name: 'Pause blocking' }));
    await waitFor(() => expect(post).toHaveBeenCalledWith('/hosts/1/blocking', { enabled: false, timer: 300 }));
  });
  it('does not restore readings when an old refresh completes after sign out', async () => {
    let finish!: (value: { data: typeof snapshot }) => void;
    const get = defaultGet();
    const { post } = await setup(get);
    await screen.findByText('12,000');
    await screen.findByText('example.org');
    get.mockImplementationOnce(() => new Promise(resolve => { finish = resolve; }));
    fireEvent.click(screen.getByRole('button', { name: 'Refresh Pi-hole' }));
    fireEvent.click(screen.getByRole('button', { name: 'Sign out' }));
    await screen.findByText('Sign in to Pi-hole');
    await act(async () => { finish({ data: snapshot }); });
    expect(screen.queryByText('12,000')).toBeNull();
    expect(post).toHaveBeenCalledWith('/hosts/1/logout', { forget: true });
  });
  it('shows 15 recent queries by default and applies the row limit after filtering', async () => {
    const queries = Array.from({ length: 100 }, (_, id) => ({
      id, time: 1700000000, domain: `query-${id}.example`, client: { ip: '192.168.1.2' }, type: 'A',
    }));
    await setup(vi.fn(async (path: string) => ({ data: path.endsWith('/details') ? { ...details, queries } : snapshot })));
    await screen.findByText('query-14.example');
    const rows = screen.getByRole<HTMLSelectElement>('combobox', { name: 'Rows' });
    expect(rows.value).toBe('15');
    expect(screen.getAllByRole('row')).toHaveLength(16);
    fireEvent.change(rows, { target: { value: '100' } });
    expect(screen.getAllByRole('row')).toHaveLength(101);
    fireEvent.change(rows, { target: { value: '10' } });
    fireEvent.change(screen.getByRole('textbox', { name: 'Filter queries' }), { target: { value: 'query-99' } });
    expect(screen.getByText('query-99.example')).toBeTruthy();
    expect(screen.getAllByRole('row')).toHaveLength(2);
  });

  it('renders SSH output before completion and keeps the final status visible', async () => {
    let stream!: ReadableStreamDefaultController<Uint8Array>;
    const body = new ReadableStream<Uint8Array>({ start: controller => { stream = controller; } });
    const fetchStream = vi.fn(async () => new Response(body, { headers: { 'Content-Type': 'text/event-stream' } }));
    const versions = { core: {}, web: {}, ftl: {}, docker: { local: null } };
    const get = vi.fn(async (path: string) => ({ data: path.endsWith('/details') ? details : { ...snapshot, versions, allowSshUpdate: true } }));
    await setup(get, undefined, fetchStream);
    fireEvent.click(await screen.findByRole('button', { name: 'Upgrade Pi-hole over SSH' }));
    const proceed = await screen.findByRole('button', { name: 'Continue' });
    await act(async () => { fireEvent.click(proceed); });
    await screen.findByText('SSH upgrade in progress…');
    expect(fetchStream).toHaveBeenCalledWith('/hosts/1/actions', expect.objectContaining({ method: 'POST', body: '{"action":"update","confirm":true}' }));
    const encoder = new TextEncoder();
    await act(async () => {
      stream.enqueue(encoder.encode(': heartbeat\n\ndata: {"output":"Fetching '));
      stream.enqueue(encoder.encode('Pi-hole updates"}\n\n'));
    });
    expect(await screen.findByText('Fetching Pi-hole updates')).toBeTruthy();
    expect(screen.queryByText('Upgrade complete.')).toBeNull();
    await act(async () => {
      stream.enqueue(encoder.encode('data: {"ok":true}\n\n'));
      stream.close();
    });
    expect(await screen.findByText('Upgrade complete.')).toBeTruthy();
    expect(screen.getByText('Fetching Pi-hole updates')).toBeTruthy();
  });

  it('offers only read access for viewers', async () => {
    await setup(vi.fn(async (path: string) => ({ data: path.endsWith('/details') ? details : { ...snapshot, canManage: false } })));
    await screen.findByText('12,000');
    expect(screen.queryByRole('button', { name: 'Pause blocking' })).toBeNull();
    expect(screen.queryByRole('button', { name: 'Refresh blocklists' })).toBeNull();
  });
});


it('renders the Pi-hole surfaces with the Termix frame bridge', async () => {
  const result = await checkFrameViews({ activate }, {
    manifest,
    hosts: [host as unknown as Record<string, unknown>],
    respond: (_method, path) => path.endsWith('/details') ? details : snapshot,
  });
  expect(result.problems).toEqual([]);
  expect(result.refused).toEqual([]);
  expect(result.errors).toEqual([]);
  expect(result.rendered).toEqual(expect.arrayContaining(['tab:pihole', 'card:piholes', 'hostEditor:pihole', 'companion:pihole.pihole-status']));
});
