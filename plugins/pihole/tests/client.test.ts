import { afterEach, describe, expect, it } from "vitest";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { normalizeBaseUrl, PiholeClient } from "../src/backend/client";

const servers: ReturnType<typeof createServer>[] = [];
afterEach(async () => {
  await Promise.all(servers.splice(0).map(server => new Promise<void>(resolve => {
    server.closeAllConnections(); server.close(() => resolve());
  })));
});
async function mock(handler: (request: IncomingMessage, response: ServerResponse) => void): Promise<string> {
  const server = createServer(handler);
  servers.push(server);
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", resolve);
  });
  return `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
}
function json(response: ServerResponse, value: unknown, status = 200) {
  response.writeHead(status, { "Content-Type": "application/json" });
  response.end(JSON.stringify(value));
}
async function body(request: IncomingMessage): Promise<unknown> {
  let data = "";
  for await (const chunk of request) data += chunk;
  return JSON.parse(data);
}
const session = { valid: true, sid: "server-only-sid", totp: false, validity: 300 };

describe("Pi-hole v6 client", () => {
  it("normalizes server, admin, API and reverse proxy URLs and rejects unsafe URLs", () => {
    for (const path of ["", "/", "/admin/", "/api/"]) expect(normalizeBaseUrl(`https://pi.hole${path}`)).toBe("https://pi.hole/api/");
    expect(normalizeBaseUrl("https://proxy.test/pihole/admin")).toBe("https://proxy.test/pihole/api/");
    for (const url of ["ftp://pi.hole", "https://user:pass@pi.hole", "https://pi.hole?sid=secret", "https://pi.hole#hash", "pi.hole"]) expect(() => normalizeBaseUrl(url)).toThrow();
  });

  it("logs in with TOTP, sends SID in the header and logs out using DELETE", async () => {
    const requests: string[] = [];
    const url = await mock((request, response) => { void (async () => {
      requests.push(`${request.method} ${request.url}`);
      if (request.method === "POST") {
        expect(await body(request)).toEqual({ password: "secret", totp: 12345 });
        expect(request.headers["x-ftl-sid"]).toBeUndefined();
        json(response, { session: { ...session, totp: true } });
      } else {
        expect(request.headers["x-ftl-sid"]).toBe(session.sid);
        if (request.method === "DELETE") { response.writeHead(204); response.end(); }
        else json(response, { blocking: "enabled", timer: null });
      }
    })(); });
    const client = new PiholeClient(url);
    expect((await client.login("secret", "012345")).valid).toBe(true);
    expect(await client.blocking()).toEqual({ blocking: "enabled", timer: null });
    await client.logout();
    expect(requests).toEqual(["POST /api/auth", "GET /api/dns/blocking", "DELETE /api/auth"]);
  });

  it("renews once for concurrent unauthorized requests using the saved application password", async () => {
    let logins = 0;
    const url = await mock((request, response) => { void (async () => {
      if (request.url === "/api/auth") {
        logins++;
        expect(await body(request)).toEqual({ password: "app-password" });
        json(response, { session });
      } else if (!request.headers["x-ftl-sid"]) json(response, { error: { key: "unauthorized" } }, 401);
      else json(response, { blocking: "enabled", timer: null });
    })(); });
    const client = new PiholeClient(url, "app-password");
    const results = await Promise.all([client.blocking(), client.blocking(), client.blocking()]);
    expect(results.every(value => value.blocking === "enabled")).toBe(true);
    expect(logins).toBe(1);
  });

  it("does not loop after a second 401 or automatically replay TOTP", async () => {
    let logins = 0;
    const url = await mock((request, response) => {
      if (request.url === "/api/auth") { logins++; json(response, { session }); }
      else json(response, { error: { key: "unauthorized", message: "Unauthorized" } }, 401);
    });
    const client = new PiholeClient(url, "app-password");
    await expect(client.blocking()).rejects.toMatchObject({ status: 401 });
    expect(logins).toBe(1);
    await client.login("regular-password", "123456");
    await expect(client.blocking()).rejects.toMatchObject({ status: 401 });
    expect(logins).toBe(2);
  });

  it("stops automatic login when Pi-hole requires a one-time code", async () => {
    let logins = 0;
    const url = await mock((request, response) => {
      if (request.url === "/api/auth") logins++;
      json(response, { session: { valid: false, sid: null, totp: true } }, 401);
    });
    const client = new PiholeClient(url, "regular-password");
    await expect(client.blocking()).rejects.toMatchObject({ code: "totp_required", status: 401 });
    await expect(client.blocking()).rejects.toMatchObject({ code: "totp_required", status: 401 });
    expect(logins).toBe(1);
  });

  it("extracts the real API response shapes and sends blocking payload", async () => {
    const summary = { queries: { total: 10, blocked: 2, percent_blocked: 20 }, clients: { active: 3 }, gravity: { domains_being_blocked: 42 } };
    const payloads: unknown[] = [];
    const routes: Record<string, unknown> = {
      "/api/stats/summary": summary,
      "/api/info/version": { version: Object.fromEntries([
        ...["core", "web", "ftl"].map(key => [key, { local: { version: "v6.2" }, remote: { version: "v6.2" } }]),
        ["docker", { local: null, remote: null }],
      ]) },
      "/api/info/system": { system: { uptime: 3600 } },
      "/api/stats/top_domains?count=10&blocked=true": { domains: [{ domain: "ads.test", count: 7 }] },
      "/api/stats/top_clients?count=10": { clients: [{ ip: "192.0.2.1", name: null, count: 10 }] },
      "/api/queries?length=100": { queries: [{ domain: "test.example", time: 123, client: { ip: "192.0.2.1", name: null } }] },
      "/api/history": { history: [{ timestamp: 123, total: 10, blocked: 2, cached: 1, forwarded: 7 }] },
    };
    const url = await mock((request, response) => { void (async () => {
      if (request.url === "/api/dns/blocking") { payloads.push(await body(request)); json(response, { blocking: "disabled", timer: 60 }); }
      else json(response, routes[request.url!]);
    })(); });
    const client = new PiholeClient(url);
    expect(await client.summary()).toEqual(summary);
    expect((await client.versions()).core.local.version).toBe("v6.2");
    expect((await client.system()).uptime).toBe(3600);
    expect(await client.topDomains(true)).toEqual([{ domain: "ads.test", count: 7 }]);
    expect((await client.topClients())[0].ip).toBe("192.0.2.1");
    expect((await client.recentQueries())[0].domain).toBe("test.example");
    expect((await client.history())[0].blocked).toBe(2);
    expect(await client.setBlocking(false, 60)).toEqual({ blocking: "disabled", timer: 60 });
    expect(payloads).toEqual([{ blocking: false, timer: 60 }]);
    expect(() => client.setBlocking(false, -1)).toThrow();
  });

  it("uses the supported gravity stream and safely encodes domain deletion paths", async () => {
    const calls: string[] = [];
    const url = await mock((request, response) => { void (async () => {
      calls.push(`${request.method} ${request.url}`);
      if (request.url === "/api/action/gravity?color=false") { response.writeHead(200, { "Content-Type": "text/plain" }); response.write("Updating\n"); response.end("Done\n"); }
      else if (request.method === "DELETE") { response.writeHead(204); response.end(); }
      else if (request.url === "/api/domains/deny/regex") { expect(await body(request)).toEqual({ domain: "ads/.+", enabled: true, comment: "Added from Termix" }); json(response, { processed: { success: [{ item: "ads/.+" }], errors: [] } }, 201); }
      else json(response, { status: "success" });
    })(); });
    const client = new PiholeClient(url);
    expect(await client.updateGravity()).toBe("Updating\nDone\n");
    await client.addDomain("ads/.+", "deny", "regex");
    await client.removeDomain("ads/.+", "deny", "regex");
    await client.restartDns();
    expect(calls).toContain("DELETE /api/domains/deny/regex/ads%2F.%2B");
    expect(calls).toContain("POST /api/action/restartdns");
  });

  it("rejects per-domain errors even when Pi-hole returns HTTP 200", async () => {
    const url = await mock((_request, response) => json(response, { processed: { errors: [{ item: "example.com", error: "The item is already present" }] } }));
    await expect(new PiholeClient(url).addDomain("example.com", "deny")).rejects.toMatchObject({ code: "domain_error" });
  });

  it("detects the terminal gravity failure marker despite HTTP 200", async () => {
    const url = await mock((_request, response) => {
      response.writeHead(200, { "Content-Type": "text/plain" });
      response.write("Downloading blocklists\n");
      response.end("Gravity failed\n");
    });
    await expect(new PiholeClient(url).updateGravity()).rejects.toMatchObject({ code: "gravity_failed", status: 502 });
  });

  it("rejects successful proxy JSON responses that are not Pi-hole API data", async () => {
    const url = await mock((_request, response) => json(response, { hello: "proxy" }));
    const client = new PiholeClient(url);
    for (const read of [() => client.summary(), () => client.blocking(), () => client.versions(), () => client.system(), () => client.topDomains(), () => client.topClients(), () => client.recentQueries(), () => client.history()]) {
      await expect(read()).rejects.toMatchObject({ code: "invalid_response", status: 502 });
    }
  });

  it("requires Pi-hole version and container metadata before software maintenance", async () => {
    const url = await mock((_request, response) => json(response, { version: { core: { local: { version: "v6.2" } } } }));
    await expect(new PiholeClient(url).versions()).rejects.toMatchObject({ code: "invalid_response" });
  });

  it("does not report successful mutations from unrelated HTTP 200 JSON", async () => {
    const url = await mock((_request, response) => json(response, { hello: "proxy" }));
    const client = new PiholeClient(url);
    await expect(client.restartDns()).rejects.toMatchObject({ code: "invalid_response" });
    await expect(client.addDomain("ads.example", "deny")).rejects.toMatchObject({ code: "invalid_response" });
  });

  it("uses the supplied capability-scoped fetch implementation", async () => {
    const calls: string[] = [];
    const fetcher: typeof fetch = async (input) => {
      calls.push(String(input));
      return new Response(JSON.stringify({ blocking: "enabled", timer: null }), { headers: { "Content-Type": "application/json" } });
    };
    expect(await new PiholeClient("https://pi.hole", undefined, { fetch: fetcher }).blocking()).toEqual({ blocking: "enabled", timer: null });
    expect(calls).toEqual(["https://pi.hole/api/dns/blocking"]);
  });

  it("rejects non-API responses and redirects instead of forwarding a session", async () => {
    const url = await mock((request, response) => {
      if (request.url === "/api/auth") json(response, { session });
      else { response.writeHead(302, { Location: "/stolen" }); response.end(); }
    });
    const client = new PiholeClient(url);
    await client.login("secret");
    await expect(client.summary()).rejects.toMatchObject({ code: "connection_failed" });
    const html = await mock((_request, response) => { response.writeHead(200, { "Content-Type": "text/html" }); response.end("<html>Login</html>"); });
    await expect(new PiholeClient(html).summary()).rejects.toMatchObject({ code: "invalid_response" });
  });

  it("times out while waiting for a response body", async () => {
    const url = await mock((_request, response) => { response.writeHead(200, { "Content-Type": "application/json" }); response.write("{"); });
    await expect(new PiholeClient(url, undefined, { timeoutMs: 25 }).summary()).rejects.toMatchObject({ code: "timeout", status: 504 });
  });
});
