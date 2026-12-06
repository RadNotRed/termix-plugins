import express from "express";
import { createServer, type Server } from "node:http";
import { PassThrough } from "node:stream";
import { AsyncLocalStorage } from "node:async_hooks";
import type { AddressInfo } from "node:net";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { PluginContext } from "@termix-ssh/plugin-sdk/backend";
import { mountRoutes } from "../src/backend/index.js";

const clients = vi.hoisted(() => ({ created: [] as Array<{ url: string; password?: string; login: ReturnType<typeof vi.fn>; logout: ReturnType<typeof vi.fn>; setBlocking: ReturnType<typeof vi.fn>; restartDns: ReturnType<typeof vi.fn>; updateGravity: ReturnType<typeof vi.fn>; versions: ReturnType<typeof vi.fn> }> }));
vi.mock("../src/backend/client.js", async importOriginal => {
  const actual = await importOriginal<typeof import("../src/backend/client.js")>();
  return {
    ...actual,
    PiholeClient: class {
      login = vi.fn(async () => ({ sid: "never-send-me", valid: true }));
      logout = vi.fn(async () => undefined);
      summary = vi.fn(async () => ({ queries: { total: 100 } }));
      blocking = vi.fn(async () => ({ blocking: "enabled", timer: null }));
      setBlocking = vi.fn(async () => ({ blocking: "disabled", timer: 30 }));
      versions = vi.fn(async () => ({ core: { local: { version: "v6" }, remote: {} }, web: { local: { version: "v6" }, remote: {} }, ftl: { local: { version: "v6" }, remote: {} }, docker: { local: null } }));
      system = vi.fn(async () => ({ uptime: 500 }));
      topDomains = vi.fn(async () => []);
      topClients = vi.fn(async () => []);
      recentQueries = vi.fn(async () => []);
      history = vi.fn(async () => []);
      restartDns = vi.fn(async () => undefined);
      updateGravity = vi.fn(async () => "updated");
      addDomain = vi.fn(async () => undefined);
      removeDomain = vi.fn(async () => undefined);
      constructor(public url: string, public password?: string) { clients.created.push(this); }
    },
  };
});

describe("Pi-hole route authorization and sessions", () => {
  let server: Server;
  let origin: string;
  let dispose: () => Promise<void>;
  let manageable: boolean;
  let visible: boolean;
  let settings: Record<string, unknown>;
  let secrets: Map<string, string>;
  let ctx: PluginContext;
  const actor = new AsyncLocalStorage<string>();
  async function request(path: string, body?: unknown, user = "alice", method = body === undefined ? "GET" : "POST", accept = "application/json") {
    return fetch(`${origin}/hosts/1/${path}`, { method, headers: { "Content-Type": "application/json", "X-Test-User": user, Accept: accept }, ...(body === undefined ? {} : { body: JSON.stringify(body) }) });
  }
  beforeEach(async () => {
    clients.created.length = 0;
    manageable = true;
    visible = true;
    settings = { enabled: true, baseUrl: "http://pi.hole", allowSshUpdate: true };
    secrets = new Map();
    ctx = {
      currentActor: () => actor.getStore(),
      hosts: {
        checkAccess: vi.fn(async (_id: number, level: string) => ({ hasAccess: visible && (level !== "manage" || manageable), isOwner: manageable })),
        get: vi.fn(async () => ({ id: 1, ip: "192.0.2.1", username: "root" })),
      },
      settings: { getHost: vi.fn(async (_id: number, key: string) => settings[key]) },
      secrets: {
        get: vi.fn(async (key: string) => secrets.get(`${actor.getStore()}:${key}`) ?? null),
        set: vi.fn(async (key: string, value: string | null) => { if (value === null) secrets.delete(`${actor.getStore()}:${key}`); else secrets.set(`${actor.getStore()}:${key}`, value); }),
        delete: vi.fn(async (key: string) => { secrets.delete(`${actor.getStore()}:${key}`); }),
      },
      ssh: { connect: vi.fn(), exec: vi.fn(async () => ({ code: 0, stdout: "updated", stderr: "", timedOut: false, truncated: false })) },
    } as unknown as PluginContext;
    const app = express();
    app.use(express.json());
    app.use((req, _res, next) => actor.run(String(req.headers["x-test-user"]), next));
    const router = express.Router();
    dispose = mountRoutes(ctx, router);
    app.use(router);
    server = createServer(app);
    await new Promise<void>((resolve, reject) => { server.once("error", reject); server.listen(0, "127.0.0.1", resolve); });
    origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  });
  afterEach(async () => {
    await dispose?.();
    if (!server?.listening) return;
    server.closeAllConnections();
    await new Promise<void>(resolve => server.close(() => resolve()));
  });

  it("checks view access before reading host secrets", async () => {
    visible = false;
    expect((await request("snapshot")).status).toBe(403);
    expect(ctx.settings.getHost).not.toHaveBeenCalled();
    expect(ctx.secrets.get).not.toHaveBeenCalled();
    expect(clients.created).toHaveLength(0);
  });

  it("requires manage access for every mutation", async () => {
    manageable = false;
    for (const [path, input] of [["blocking", { enabled: false }], ["actions", { action: "gravity", confirm: true }], ["domains", { domain: "ads.example", type: "deny" }]] as const) {
      expect((await request(path, input)).status).toBe(403);
    }
    expect(clients.created).toHaveLength(0);
  });

  it("never returns upstream SID and remembers only explicit per-user consent", async () => {
    const response = await request("login", { password: "app-secret", remember: true });
    expect(await response.json()).toEqual({ ok: true });
    expect(JSON.parse(secrets.get("alice:host:1")!)).toEqual({ baseUrl: "http://pi.hole/api/", password: "app-secret" });
    await request("snapshot", undefined, "bob");
    expect(clients.created.at(-1)?.password).toBeUndefined();
    expect(clients.created).toHaveLength(2);
    await request("logout", {});
    expect(secrets.has("alice:host:1")).toBe(false);
    expect(clients.created[0]!.logout).toHaveBeenCalled();
  });

  it("rechecks authorization with cached credentials and invalidates changed endpoint", async () => {
    await request("login", { password: "transient" });
    expect(secrets.size).toBe(0);
    await request("snapshot");
    expect(clients.created).toHaveLength(1);
    settings.baseUrl = "http://other.pi.hole";
    await request("snapshot");
    expect(clients.created).toHaveLength(2);
    expect(clients.created[0]!.logout).toHaveBeenCalled();
    visible = false;
    expect((await request("snapshot")).status).toBe(403);
  });

  it("never redirects remembered passwords when a host endpoint changes", async () => {
    await request("login", { password: "app-secret", remember: true });
    settings.baseUrl = "https://changed.example/admin";
    await request("snapshot");
    expect(clients.created.at(-1)?.url).toBe("https://changed.example/api/");
    expect(clients.created.at(-1)?.password).toBeUndefined();
    expect(clients.created[0]!.logout).toHaveBeenCalled();
    // Unbound credentials are never accepted either.
    secrets.set("alice:host:1", "old-plain-secret");
    await request("snapshot", undefined, "alice");
    expect(clients.created.at(-1)?.password).toBeUndefined();
  });

  it("rejects a pending secret read after logout instead of resurrecting credentials", async () => {
    await request("login", { password: "app-secret", remember: true });
    const saved = secrets.get("alice:host:1")!;
    let release!: () => void;
    let started!: () => void;
    const begun = new Promise<void>(resolve => { started = resolve; });
    vi.mocked(ctx.secrets.get).mockImplementationOnce(async () => { started(); await new Promise<void>(resolve => { release = resolve; }); return saved; });
    const pending = request("snapshot");
    await begun;
    expect((await request("logout", {})).status).toBe(200);
    release();
    expect((await pending).status).toBe(409);
    expect(clients.created).toHaveLength(1);
    expect(secrets.has("alice:host:1")).toBe(false);
  });

  it("serializes logout with a pending login and guards login during disposal", async () => {
    let release!: () => void;
    let started!: () => void;
    const begun = new Promise<void>(resolve => { started = resolve; });
    vi.mocked(ctx.secrets.set).mockImplementationOnce(async () => { started(); await new Promise<void>(resolve => { release = resolve; }); });
    const pending = request("login", { password: "app-secret", remember: true });
    await begun;
    expect((await request("logout", {})).status).toBe(409);
    await dispose();
    release();
    expect((await pending).status).toBe(503);
    expect(clients.created[0]!.logout).toHaveBeenCalled();
  });

  it("maps Pi-hole authentication failures away from Termix's 401 logout handler", async () => {
    await request("snapshot");
    const { PiholeError } = await import("../src/backend/client.js");
    clients.created[0]!.setBlocking.mockRejectedValueOnce(new PiholeError("secret body", 401, "unauthorized"));
    const response = await request("blocking", { enabled: false, timer: 30 });
    expect(response.status).toBe(409);
    expect(await response.json()).toEqual({ error: "Sign in to Pi-hole to continue.", code: "PIHOLE_AUTH_REQUIRED" });
  });

  it("requires confirmation and rejects SSH container updates", async () => {
    expect((await request("actions", { action: "update" })).status).toBe(400);
    await request("snapshot");
    clients.created[0]!.versions.mockResolvedValueOnce({ ...(await (clients.created[0]!.versions as () => Promise<Record<string, unknown>>)()), docker: { local: "2026.1" } });
    const response = await request("actions", { action: "update", confirm: true });
    expect(response.status).toBe(409);
    expect((await response.json()).code).toBe("CONTAINER_UPDATE");
    expect(ctx.ssh.exec).not.toHaveBeenCalled();
  });

  it("refuses SSH updates when Pi-hole version identification is malformed", async () => {
    await request("snapshot");
    clients.created[0]!.versions.mockResolvedValueOnce({ docker: { local: null } });
    const response = await request("actions", { action: "update", confirm: true });
    expect(response.status).toBe(409);
    expect((await response.json()).code).toBe("INVALID_VERSION_INFO");
    expect(ctx.ssh.exec).not.toHaveBeenCalled();
  });

  it("runs confirmed native software upgrades only when explicitly enabled", async () => {
    settings.allowSshUpdate = false;
    expect((await request("actions", { action: "update", confirm: true })).status).toBe(409);
    expect(ctx.ssh.exec).not.toHaveBeenCalled();
    settings.allowSshUpdate = true;
    const result = await request("actions", { action: "update", confirm: true });
    expect(result.status).toBe(200);
    expect((await result.json()).output).toBe("updated");
    expect(ctx.ssh.exec).toHaveBeenCalledWith(1, expect.stringContaining("sudo -n pihole -up"), { timeoutMs: 600000, maxOutputBytes: 262144 });
    vi.mocked(ctx.ssh.exec).mockResolvedValueOnce({ code: null, stdout: "", stderr: "", timedOut: true, truncated: false });
    const timedOut = await request("actions", { action: "update", confirm: true });
    expect(timedOut.status).toBe(504);
    expect((await timedOut.json()).code).toBe("UPDATE_TIMEOUT");
  });

  it("streams SSH output before the command exits and reports a remote failure", async () => {
    const channel = Object.assign(new PassThrough(), { stderr: new PassThrough() });
    const closeSsh = vi.fn();
    const exec = vi.fn((_command, callback: (error: undefined, stream: typeof channel) => void) => callback(undefined, channel));
    vi.mocked(ctx.ssh.connect).mockResolvedValueOnce({ client: { exec }, host: {} as never, jumpClient: null, dispose: closeSsh });
    const response = await request("actions", { action: "update", confirm: true }, "alice", "POST", "text/event-stream");
    expect(response.status).toBe(200);
    expect(response.headers.get("content-type")).toContain("text/event-stream");
    expect(exec).toHaveBeenCalledWith(expect.stringContaining("sudo -n pihole -up"), expect.any(Function));

    const reader = response.body!.pipeThrough(new TextDecoderStream()).getReader();
    channel.write(Buffer.from("Downloading update\n"));
    channel.stderr.write(Buffer.from("Repository unavailable\n"));
    let output = "";
    while (!output.includes("Repository unavailable")) {
      const chunk = await reader.read();
      if (chunk.done) throw new Error("The response closed before SSH output arrived.");
      output += chunk.value;
    }
    expect(output).toContain("Downloading update");
    expect(closeSsh).not.toHaveBeenCalled();
    expect((await request("actions", { action: "restartDns", confirm: true }, "bob")).status).toBe(409);
    channel.emit("close", 1);
    for (;;) {
      const chunk = await reader.read();
      if (chunk.done) break;
      output += chunk.value;
    }
    expect(output).toContain('"ok":false');
    expect(output).toContain("The update failed.");
    expect(closeSsh).toHaveBeenCalledOnce();
  });

  it("serializes actions across users for the same host", async () => {
    await request("snapshot");
    let finish!: () => void;
    let started!: () => void;
    const begun = new Promise<void>(resolve => { started = resolve; });
    clients.created[0]!.updateGravity.mockImplementationOnce(async () => { started(); await new Promise<void>(resolve => { finish = resolve; }); return "done"; });
    const first = request("actions", { action: "gravity", confirm: true });
    await begun;
    const second = await request("actions", { action: "restartDns", confirm: true }, "bob");
    expect(second.status).toBe(409);
    expect((await second.json()).code).toBe("OPERATION_IN_PROGRESS");
    finish();
    expect((await first).status).toBe(200);
  });

  it("validates durations and one-time codes before contacting Pi-hole", async () => {
    expect((await request("blocking", { enabled: false, timer: -1 })).status).toBe(400);
    expect((await request("login", { password: "secret", totp: "123" })).status).toBe(400);
    expect((await request("login", { password: "secret", totp: "123456", remember: true })).status).toBe(400);
    expect(clients.created).toHaveLength(0);
  });
});
