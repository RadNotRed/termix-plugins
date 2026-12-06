import { createHash } from "node:crypto";
import type { Request, Response, Router } from "express";
import { StringDecoder } from "node:string_decoder";
import type { Readable } from "node:stream";
import type { PluginContext } from "@termix-ssh/plugin-sdk/backend";
import { PiholeClient, PiholeError, normalizeBaseUrl, type DomainKind, type DomainType } from "./client.js";

const IDLE_MS = 15 * 60_000;
const SSH_TIMEOUT_MS = 600_000;
const MAX_SSH_OUTPUT_BYTES = 262_144;
const UPGRADE_COMMAND = "if [ -f /.dockerenv ] || [ -f /run/.containerenv ] || grep -qaE '(docker|kubepods|containerd)' /proc/1/cgroup; then echo 'Container installation: update through your deployment manager.' >&2; exit 78; fi; if [ \"$(id -u)\" = 0 ]; then pihole -up; else sudo -n pihole -up; fi";
const UPGRADE_FAILURE = "The update failed. Check Pi-hole on the host and ensure SSH can run pihole -up as root or with noninteractive sudo.";

interface UpgradeChannel extends Readable {
  stderr: Readable;
}
interface UpgradeSshClient {
  exec(command: string, callback: (error: Error | undefined, channel: UpgradeChannel) => void): void;
}
class RouteError extends Error {
  constructor(message: string, readonly status: number, readonly code: string) { super(message); }
}
const upgradeTimeout = () => new RouteError("The update timed out. Check the Pi-hole host before retrying.", 504, "UPDATE_TIMEOUT");

function checkUpgradeResult(code: number | null) {
  if (code === 78) throw new RouteError("Update container installations through your container deployment manager.", 409, "CONTAINER_UPDATE");
  if (code !== 0) throw new RouteError(UPGRADE_FAILURE, 502, "UPDATE_FAILED");
}

async function streamUpgrade(ctx: PluginContext, hostId: number, res: Response) {
  let disconnected = false;
  res.once("close", () => { disconnected = true; });
  res.set({
    "Content-Type": "text/event-stream; charset=utf-8",
    "Cache-Control": "no-store, no-transform",
    "X-Accel-Buffering": "no",
  });
  const write = (event: { output: string } | { ok: boolean; error?: string; truncated?: boolean }) => {
    if (!disconnected) res.write(`data: ${JSON.stringify(event)}\n\n`);
  };
  write({ output: "Connecting over SSH…\n" });
  const heartbeat = setInterval(() => { if (!disconnected) res.write(": keepalive\n\n"); }, 15_000);
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    const { client, dispose } = await ctx.ssh.connect<UpgradeSshClient>(hostId, { purpose: "pihole-update" });
    let truncated = false;
    try {
      if (disconnected) return;
      let remaining = MAX_SSH_OUTPUT_BYTES;
      const code = await new Promise<number | null>((resolve, reject) => {
        timer = setTimeout(() => {
          reject(upgradeTimeout());
        }, SSH_TIMEOUT_MS);
        client.exec(UPGRADE_COMMAND, (error, channel) => {
          if (error) { reject(error); return; }
          write({ output: "Running pihole -up…\n" });
          // Each SSH stream can split a UTF-8 character across chunks.
          const stdout = new StringDecoder("utf8");
          const stderr = new StringDecoder("utf8");
          const forward = (decoder: StringDecoder) => (chunk: Buffer | Uint8Array) => {
            const bytes = Buffer.from(chunk);
            if (bytes.length > remaining) truncated = true;
            const output = decoder.write(bytes.subarray(0, remaining));
            remaining = Math.max(0, remaining - bytes.length);
            if (output) write({ output });
          };
          channel.on("data", forward(stdout));
          channel.stderr.on("data", forward(stderr));
          channel.once("error", reject);
          channel.stderr.once("error", reject);
          channel.once("close", (exitCode?: number) => {
            const tail = stdout.end() + stderr.end();
            if (tail) write({ output: tail });
            resolve(exitCode ?? null);
          });
        });
      });
      checkUpgradeResult(code);
    } finally {
      clearTimeout(timer);
      await dispose();
    }
    write({ ok: true, truncated });
  } catch (error) {
    write({ ok: false, error: error instanceof RouteError ? error.message : UPGRADE_FAILURE });
  } finally {
    clearInterval(heartbeat);
    res.end();
  }
}

interface CachedSession { client: PiholeClient; fingerprint: string; touched: number }

/** Exported to exercise the mounted routes without a running Termix instance. */
export function mountRoutes(ctx: PluginContext, router: Router): () => Promise<void> {
  const sessions = new Map<string, CachedSession>();
  const authGeneration = new Map<string, number>();
  const changingAuth = new Set<string>();
  const operations = new Set<number>();
  let disposed = false;
  const retire = (entry: CachedSession) => entry.client.logout().catch(() => undefined);
  const sweep = setInterval(() => {
    for (const [key, entry] of sessions) {
      if (Date.now() - entry.touched > IDLE_MS) { sessions.delete(key); void retire(entry); }
    }
  }, 60_000);
  sweep.unref();

  const route = (run: (req: Request, res: Response) => Promise<unknown>) => async (req: Request, res: Response) => {
    try {
      if (disposed) throw new RouteError("Pi-hole plugin is stopping.", 503, "PLUGIN_STOPPING");
      await run(req, res);
    } catch (error) {
      if (res.headersSent) return;
      if (error instanceof RouteError) { res.status(error.status).json({ error: error.message, code: error.code }); return; }
      if (error instanceof PiholeError) {
        if (error.status === 401 || error.code === "totp_required") {
          res.status(409).json({ error: error.code === "totp_required" ? "Sign in with your Pi-hole password and current authentication code." : "Sign in to Pi-hole to continue.", code: "PIHOLE_AUTH_REQUIRED" });
        } else {
          const safeMessages: Record<string, string> = {
            timeout: "Pi-hole timed out. Check its status before retrying an action.",
            connection_failed: "Could not reach Pi-hole. Check the URL, network, and TLS certificate.",
            invalid_response: "Unexpected Pi-hole response. Check the URL and use Pi-hole v6 or newer.",
            invalid_url: "Enter an HTTP or HTTPS Pi-hole URL without credentials, a query, or a fragment.",
            response_too_large: "Pi-hole returned too much data. Check the web interface for complete results.",
            gravity_failed: "The blocklist refresh failed. Check the Pi-hole web interface and logs for details.",
          };
          res.status(error.status >= 400 && error.status < 600 ? error.status : 502).json({ error: safeMessages[error.code] ?? "Pi-hole rejected the request. Check your permissions and the Pi-hole web interface.", code: error.code });
        }
        return;
      }
      res.status(502).json({ error: "The Pi-hole operation failed. Check the host connection and try again.", code: "OPERATION_FAILED" });
    }
  };

  async function config(req: Request, level: "view" | "manage" = "view") {
    const userId = ctx.currentActor();
    if (!userId) throw new RouteError("Sign in to Termix to continue.", 403, "FORBIDDEN");
    const rawId = String(req.params.id);
    const hostId = Number(rawId);
    if (!/^\d+$/.test(rawId) || !Number.isSafeInteger(hostId) || hostId <= 0) throw new RouteError("Invalid host ID.", 400, "INVALID_HOST");
    const access = await ctx.hosts.checkAccess(hostId, level);
    if (!access.hasAccess) throw new RouteError("You do not have permission to use Pi-hole on this host.", 403, "FORBIDDEN");
    const host = await ctx.hosts.get(hostId);
    if (!host) throw new RouteError("Host not found.", 404, "HOST_NOT_FOUND");
    if (await ctx.settings.getHost(hostId, "enabled") !== true) throw new RouteError("Enable Pi-hole in this host's settings first.", 409, "PIHOLE_DISABLED");
    const configured = await ctx.settings.getHost<string>(hostId, "baseUrl");
    const address = host.ip.includes(":") && !host.ip.startsWith("[") ? `[${host.ip}]` : host.ip;
    const baseUrl = normalizeBaseUrl(configured?.trim() || `http://${address}`);
    const allowSshUpdate = await ctx.settings.getHost(hostId, "allowSshUpdate") === true;
    return { userId, hostId, host, baseUrl, allowSshUpdate, key: `${userId}:${hostId}`, secretKey: `host:${hostId}` };
  }

  async function connection(c: Awaited<ReturnType<typeof config>>) {
    const generation = authGeneration.get(c.key) ?? 0;
    const assertCurrent = () => {
      if (disposed) throw new RouteError("Pi-hole plugin is stopping.", 503, "PLUGIN_STOPPING");
      if (changingAuth.has(c.key) || (authGeneration.get(c.key) ?? 0) !== generation) throw new RouteError("The Pi-hole login changed. Refresh to continue.", 409, "LOGIN_CHANGED");
    };
    assertCurrent();
    const stored = await ctx.secrets.get(c.secretKey);
    assertCurrent();
    let savedPassword: string | null = null;
    try {
      const credential = stored ? JSON.parse(stored) : null;
      // A host editor may change the endpoint, but must never redirect another
      // user's remembered credential to a new server.
      if (credential?.baseUrl === c.baseUrl && typeof credential.password === "string") savedPassword = credential.password;
    } catch { /* An unbound or malformed credential requires an explicit login. */ }
    const fingerprint = createHash("sha256").update(JSON.stringify([c.baseUrl, savedPassword])).digest("hex");
    const old = sessions.get(c.key);
    if (old && old.fingerprint === fingerprint && Date.now() - old.touched <= IDLE_MS) { old.touched = Date.now(); return old.client; }
    if (old) { sessions.delete(c.key); void retire(old); }
    const client = createClient(c.baseUrl, savedPassword ?? undefined);
    sessions.set(c.key, { client, fingerprint, touched: Date.now() });
    return client;
  }
  function createClient(baseUrl: string, password?: string) {
    // Let core enforce the outbound grant and pin DNS, allowing only the
    // explicitly configured Pi-hole hostname to resolve to a private address.
    return new PiholeClient(baseUrl, password, {
      fetch: (input, init) => ctx.fetch(input.href, {
        method: init.method,
        headers: Object.fromEntries(new Headers(init.headers).entries()),
        body: typeof init.body === "string" ? init.body : undefined,
        redirect: "error",
        signal: init.signal ?? undefined,
        // The signal stops the plugin's wait. The timeout also bounds core's wait for headers.
        timeoutMs: init.timeoutMs,
        allowPrivateHosts: [new URL(baseUrl).hostname],
      }),
    });
  }
  async function exclusive<T>(hostId: number, run: () => Promise<T>): Promise<T> {
    if (operations.has(hostId)) throw new RouteError("Another Pi-hole operation is running on this host.", 409, "OPERATION_IN_PROGRESS");
    operations.add(hostId);
    try { return await run(); } finally { operations.delete(hostId); }
  }
  async function changeAuthentication<T>(key: string, run: () => Promise<T>): Promise<T> {
    authGeneration.set(key, (authGeneration.get(key) ?? 0) + 1);
    changingAuth.add(key);
    try { return await run(); } finally { changingAuth.delete(key); }
  }
  function body(req: Request): Record<string, unknown> {
    if (!req.body || typeof req.body !== "object" || Array.isArray(req.body)) throw new RouteError("Send a JSON object.", 400, "INVALID_INPUT");
    return req.body;
  }

  router.post("/hosts/:id/login", route(async (req, res) => {
    const c = await config(req);
    const input = body(req);
    if (typeof input.password !== "string" || input.password.length > 4096 || (input.totp !== undefined && (typeof input.totp !== "string" || !/^\d{6}$/.test(input.totp))) || (input.remember !== undefined && typeof input.remember !== "boolean")) throw new RouteError("Enter a password and, if needed, a six-digit authentication code.", 400, "INVALID_INPUT");
    if (input.remember === true && input.totp !== undefined) throw new RouteError("Use an application password to remember a connection with two-factor authentication.", 400, "INVALID_INPUT");
    await exclusive(c.hostId, () => changeAuthentication(c.key, async () => {
      const old = sessions.get(c.key);
      sessions.delete(c.key);
      if (old) await retire(old);
      const client = createClient(c.baseUrl, input.remember === true ? input.password as string : undefined);
      try {
        await client.login(input.password as string, input.totp as string | undefined);
        if (disposed) throw new RouteError("Pi-hole plugin is stopping.", 503, "PLUGIN_STOPPING");
        await ctx.secrets.set(c.secretKey, input.remember === true ? JSON.stringify({ baseUrl: c.baseUrl, password: input.password }) : null);
        if (disposed) throw new RouteError("Pi-hole plugin is stopping.", 503, "PLUGIN_STOPPING");
        const fingerprint = createHash("sha256").update(JSON.stringify([c.baseUrl, input.remember === true ? input.password : null])).digest("hex");
        sessions.set(c.key, { client, fingerprint, touched: Date.now() });
      } catch (error) { await client.logout().catch(() => undefined); throw error; }
    }));
    res.json({ ok: true });
  }));

  const logout = route(async (req, res) => {
    const c = await config(req);
    await exclusive(c.hostId, () => changeAuthentication(c.key, async () => {
      const entry = sessions.get(c.key);
      sessions.delete(c.key);
      if (req.body?.forget !== false) await ctx.secrets.delete(c.secretKey);
      if (entry) await retire(entry);
    }));
    res.json({ ok: true });
  });
  router.post("/hosts/:id/logout", logout);
  router.delete("/hosts/:id/logout", logout);

  router.get("/hosts/:id/snapshot", route(async (req, res) => {
    const c = await config(req);
    const client = await connection(c);
    const [summary, blocking] = await Promise.all([client.summary(), client.blocking()]);
    const warnings: string[] = [];
    const [versions, system, access] = await Promise.all([
      client.versions().catch(() => { warnings.push("Version information is unavailable."); return null; }),
      client.system().catch(() => { warnings.push("System information is unavailable."); return null; }),
      ctx.hosts.checkAccess(c.hostId, "manage"),
    ]);
    res.json({ summary, blocking, versions, system, lastChecked: new Date().toISOString(), canManage: access.hasAccess, allowSshUpdate: c.allowSshUpdate, baseUrl: c.baseUrl.replace(/api\/$/, ""), warnings });
  }));

  router.get("/hosts/:id/details", route(async (req, res) => {
    const c = await config(req);
    const client = await connection(c);
    // Essential authenticated read keeps an expired login from looking like empty data.
    await client.blocking();
    const warnings: string[] = [];
    const optional = async <T>(name: string, read: () => Promise<T[]>): Promise<T[]> => {
      try { return await read(); } catch (error) {
        if (error instanceof PiholeError && error.status === 401) throw error;
        warnings.push(`${name} is unavailable.`); return [];
      }
    };
    const [topDomains, blockedDomains, topClients, queries, history] = await Promise.all([
      optional("Top domains", () => client.topDomains()), optional("Blocked domains", () => client.topDomains(true)),
      optional("Top clients", () => client.topClients()), optional("Recent queries", () => client.recentQueries()), optional("Query history", () => client.history()),
    ]);
    res.json({ topDomains, blockedDomains, topClients, queries, history, warnings });
  }));

  router.post("/hosts/:id/blocking", route(async (req, res) => {
    const c = await config(req, "manage");
    const input = body(req);
    const timer = input.timer ?? null;
    if (typeof input.enabled !== "boolean" || (timer !== null && (typeof timer !== "number" || !Number.isFinite(timer) || timer <= 0 || timer > 86400))) throw new RouteError("Choose a blocking state and a duration up to 24 hours.", 400, "INVALID_INPUT");
    const result = await exclusive(c.hostId, async () => (await connection(c)).setBlocking(input.enabled as boolean, timer as number | null));
    res.json(result);
  }));

  router.post("/hosts/:id/actions", route(async (req, res) => {
    const c = await config(req, "manage");
    const input = body(req);
    if (input.confirm !== true || !["restartDns", "gravity", "update"].includes(String(input.action))) throw new RouteError("Confirm the Pi-hole operation before continuing.", 400, "CONFIRMATION_REQUIRED");
    const result = await exclusive(c.hostId, async () => {
      const client = await connection(c);
      if (input.action === "restartDns") { await client.restartDns(); return { ok: true }; }
      if (input.action === "gravity") return { ok: true, output: await client.updateGravity() };
      if (!c.allowSshUpdate) throw new RouteError("Enable SSH software updates in this host's Pi-hole settings first.", 409, "SSH_UPDATE_DISABLED");
      const versions = await client.versions();
      if (!versions || ![versions.core, versions.web, versions.ftl].every(component => component && typeof component === "object" && component.local && typeof component.local === "object" && (component.local.version === null || typeof component.local.version === "string") && component.remote && typeof component.remote === "object") || !versions.docker || ![null, "string"].includes(versions.docker.local === null ? null : typeof versions.docker.local)) throw new RouteError("Could not identify this Pi-hole installation. Check its version before updating.", 409, "INVALID_VERSION_INFO");
      if (versions.docker?.local) throw new RouteError("Update container installations through your container deployment manager.", 409, "CONTAINER_UPDATE");
      if (req.get("accept") === "text/event-stream") {
        await streamUpgrade(ctx, c.hostId, res);
        return;
      }
      const update = await ctx.ssh.exec(c.hostId, UPGRADE_COMMAND, { timeoutMs: SSH_TIMEOUT_MS, maxOutputBytes: MAX_SSH_OUTPUT_BYTES });
      if (update.timedOut) throw upgradeTimeout();
      checkUpgradeResult(update.code);
      return { ok: true, output: `${update.stdout}\n${update.stderr}`.trim(), truncated: update.truncated };
    });
    if (result) res.json(result);
  }));

  router.post("/hosts/:id/domains", route(async (req, res) => {
    const c = await config(req, "manage");
    const input = body(req);
    const domain = typeof input.domain === "string" ? input.domain.trim() : "";
    const kind = input.kind ?? "exact";
    if (!domain || domain.length > 4096 || /[\r\n\0]/.test(domain) || !["allow", "deny"].includes(String(input.type)) || !["exact", "regex"].includes(String(kind)) || (input.remove !== undefined && typeof input.remove !== "boolean")) throw new RouteError("Enter a domain or expression and a valid allow/deny list.", 400, "INVALID_INPUT");
    await exclusive(c.hostId, async () => {
      const client = await connection(c);
      if (input.remove) await client.removeDomain(domain, input.type as DomainType, kind as DomainKind);
      else await client.addDomain(domain, input.type as DomainType, kind as DomainKind);
    });
    res.json({ ok: true });
  }));

  return async () => {
    disposed = true;
    clearInterval(sweep);
    const active = [...sessions.values()]; sessions.clear();
    await Promise.allSettled(active.map(retire));
  };
}

export async function activate(ctx: PluginContext): Promise<void> {
  ctx.settings.onValidate("host", values => {
    const errors: Record<string, string> = {};
    if (values.baseUrl !== undefined && values.baseUrl !== "") {
      try { if (typeof values.baseUrl !== "string") throw new Error(); normalizeBaseUrl(values.baseUrl); }
      catch { errors.baseUrl = "Enter an HTTP or HTTPS URL without credentials, a query, or a fragment."; }
    }
    if (values.pollInterval !== undefined && (typeof values.pollInterval !== "number" || !Number.isInteger(values.pollInterval) || values.pollInterval < 30 || values.pollInterval > 3600)) errors.pollInterval = "Choose a refresh interval from 30 to 3600 seconds.";
    return Object.keys(errors).length ? errors : undefined;
  });
  const dispose = mountRoutes(ctx, ctx.http.router<Router>());
  ctx.disposables.add(dispose);
}
