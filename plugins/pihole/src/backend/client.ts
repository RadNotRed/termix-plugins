/** Pi-hole v6 REST API. Secrets and sessions stay on the Termix server. */
export class PiholeError extends Error {
  constructor(message: string, public readonly status = 502, public readonly code = "upstream_error") {
    super(message);
    this.name = "PiholeError";
  }
}

export interface Session {
  valid: boolean;
  totp: boolean;
  sid: string | null;
  csrf?: string | null;
  validity?: number;
  message?: string | null;
}
export interface Summary {
  queries: { total: number; blocked: number; percent_blocked: number; unique_domains: number; forwarded: number; cached: number; frequency: number };
  clients: { active: number; total: number };
  gravity: { domains_being_blocked: number; last_update: number };
}
export interface Blocking { blocking: "enabled" | "disabled" | "failed" | "unknown"; timer: number | null }
export interface VersionComponent {
  local: { branch: string | null; version: string | null; hash: string | null; date?: string | null };
  remote: { version: string | null; hash: string | null };
}
export interface Versions { core: VersionComponent; web: VersionComponent; ftl: VersionComponent; docker: { local: string | null; remote: string | null } }
export interface SystemInfo {
  uptime: number;
  procs: number;
  memory: { ram: { total: number; free: number; used: number; available: number; "%used": number }; swap?: { total: number; used: number; free: number; "%used": number } };
  cpu: { nprocs: number; "%cpu": number; load: { raw: number[]; percent: number[] } };
  ftl: { "%mem": number; "%cpu": number };
}
export interface DomainCount { domain: string; count: number }
export interface ClientCount { ip: string; name: string | null; count: number }
export interface Query {
  id: number; time: number; type: string; domain: string; cname?: string | null;
  status: string | null; client: { ip: string; name: string | null };
  reply: { type: string | null; time: number }; upstream?: string | null;
}
export interface HistoryPoint { timestamp: number; total: number; cached: number; blocked: number; forwarded: number }
export type DomainType = "allow" | "deny";
export type DomainKind = "exact" | "regex";

function record(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}
function invalidResponse(): never {
  throw new PiholeError("Pi-hole returned an invalid API response. Check the API URL and Pi-hole version.", 502, "invalid_response");
}
function arrayField<T>(value: unknown, field: string): T[] {
  if (!record(value) || !Array.isArray(value[field])) invalidResponse();
  return value[field] as T[];
}

/** Accept the server, admin page, or API URL, including reverse proxy prefixes. */
export function normalizeBaseUrl(input: string): string {
  let url: URL;
  try { url = new URL(input.trim()); }
  catch { throw new PiholeError("Enter a valid Pi-hole URL.", 400, "invalid_url"); }
  if (!["http:", "https:"].includes(url.protocol) || url.username || url.password || url.search || url.hash) {
    throw new PiholeError("Use an HTTP or HTTPS URL without credentials, a query, or a fragment.", 400, "invalid_url");
  }
  url.pathname = url.pathname.replace(/\/+$/, "").replace(/\/(?:admin|api)$/, "") + "/api/";
  return url.toString();
}

type PiholeFetch = (url: URL, init: RequestInit & { timeoutMs: number }) => Promise<Response>;

export class PiholeClient {
  readonly baseUrl: string;
  private sid: string | null = null;
  private autoLogin: boolean = true;
  private reauth: Promise<Session> | undefined;
  private readonly timeoutMs: number;
  private readonly gravityTimeoutMs: number;
  private readonly fetcher: PiholeFetch;

  constructor(baseUrl: string, private readonly savedPassword?: string, options: { timeoutMs?: number; gravityTimeoutMs?: number; fetch?: PiholeFetch } = {}) {
    this.baseUrl = normalizeBaseUrl(baseUrl);
    this.timeoutMs = options.timeoutMs ?? 15_000;
    this.gravityTimeoutMs = options.gravityTimeoutMs ?? 300_000;
    this.fetcher = options.fetch ?? fetch;
  }

  async login(password: string, totp?: string | number): Promise<Session> {
    if (totp !== undefined && !/^\d{6}$/.test(String(totp).padStart(typeof totp === "number" ? 6 : 0, "0"))) {
      throw new PiholeError("Enter a six-digit authentication code.", 400, "invalid_totp");
    }
    this.sid = null;
    // A regular password plus a one-time code cannot renew an expired session.
    this.autoLogin = totp === undefined;
    const data = await this.request<{ session: Session }>("auth", "POST", { password, ...(totp === undefined ? {} : { totp: Number(totp) }) }, false);
    if (!data.session?.valid) throw new PiholeError("Pi-hole login failed.", 401, data.session?.totp ? "totp_required" : "unauthorized");
    this.sid = data.session.sid;
    return data.session;
  }

  async logout(): Promise<void> {
    try { await this.request("auth", "DELETE", undefined, false); }
    finally { this.sid = null; this.autoLogin = false; }
  }

  async summary(): Promise<Summary> {
    const data = await this.request<Summary>("stats/summary");
    if (!record(data.queries) || !record(data.clients) || !record(data.gravity) || !Number.isFinite(data.queries.total)) invalidResponse();
    return data;
  }
  async blocking(): Promise<Blocking> { return this.readBlocking(await this.request("dns/blocking")); }
  setBlocking(enabled: boolean, timer: number | null = null): Promise<Blocking> {
    if (typeof enabled !== "boolean" || (timer !== null && (!Number.isFinite(timer) || timer <= 0 || timer > 86400))) {
      throw new PiholeError("Use a positive blocking timer of at most 24 hours, or no timer.", 400, "invalid_timer");
    }
    return this.request("dns/blocking", "POST", { blocking: enabled, timer }).then(data => this.readBlocking(data));
  }
  private readBlocking(data: unknown): Blocking {
    if (!record(data) || !["enabled", "disabled", "failed", "unknown"].includes(String(data.blocking)) || !(data.timer === null || (typeof data.timer === "number" && Number.isFinite(data.timer)))) invalidResponse();
    return data as unknown as Blocking;
  }
  async versions(): Promise<Versions> {
    const { version } = await this.request<{ version: Versions }>("info/version");
    if (!record(version) || !["core", "web", "ftl"].every(key => {
      const component = version[key];
      return record(component) && record(component.local) && record(component.remote) &&
        (component.local.version === null || typeof component.local.version === "string") &&
        (component.remote.version === null || typeof component.remote.version === "string");
    }) || !record(version.docker) || !(version.docker.local === null || typeof version.docker.local === "string")) invalidResponse();
    return version;
  }
  async system(): Promise<SystemInfo> {
    const { system } = await this.request<{ system: SystemInfo }>("info/system");
    if (!record(system) || typeof system.uptime !== "number" || !Number.isFinite(system.uptime)) invalidResponse();
    return system;
  }
  async topDomains(blocked = false): Promise<DomainCount[]> { return arrayField(await this.request(`stats/top_domains?count=10&blocked=${blocked}`), "domains"); }
  async topClients(): Promise<ClientCount[]> { return arrayField(await this.request("stats/top_clients?count=10"), "clients"); }
  async recentQueries(): Promise<Query[]> { return arrayField(await this.request("queries?length=100"), "queries"); }
  async history(): Promise<HistoryPoint[]> { return arrayField(await this.request("history"), "history"); }
  async restartDns(): Promise<void> {
    const result = await this.request<{ status?: string }>("action/restartdns", "POST");
    if (result.status !== "success") invalidResponse();
  }
  async updateGravity(): Promise<string> {
    const output = await this.request<string>("action/gravity?color=false", "POST", undefined, true, true);
    // FTL commits HTTP 200 before running gravity; failures are reported in the stream.
    if (/(?:^|[\r\n])Gravity failed\r?\n?\s*$/.test(output)) {
      throw new PiholeError("Gravity failed. Check the Pi-hole web interface and logs for details.", 502, "gravity_failed");
    }
    return output;
  }

  async addDomain(domain: string, type: DomainType, kind: DomainKind = "exact"): Promise<void> {
    const path = this.domainPath(domain, type, kind);
    const data = await this.request<{ processed?: { errors?: Array<{ error: string }>; success?: Array<{ item: string }> } }>(path, "POST", { domain, enabled: true, comment: "Added from Termix" });
    if (data.processed?.errors?.length) throw new PiholeError(data.processed.errors[0]!.error, 400, "domain_error");
    if (!Array.isArray(data.processed?.success) || !data.processed.success.some(item => typeof item?.item === "string")) invalidResponse();
  }
  async removeDomain(domain: string, type: DomainType, kind: DomainKind = "exact"): Promise<void> {
    await this.request(`${this.domainPath(domain, type, kind)}/${encodeURIComponent(domain)}`, "DELETE");
  }
  private domainPath(domain: string, type: DomainType, kind: DomainKind): string {
    if (!["allow", "deny"].includes(type) || !["exact", "regex"].includes(kind) || typeof domain !== "string" || !domain.trim() || domain.length > 4096 || /[\r\n\0]/.test(domain)) {
      throw new PiholeError("Enter a domain or regular expression and a valid list type.", 400, "invalid_domain");
    }
    return `domains/${type}/${kind}`;
  }

  private async request<T>(path: string, method = "GET", body?: unknown, retry = true, text = false): Promise<T> {
    const sidAtStart = this.sid;
    const controller = new AbortController();
    const timeoutMs = text ? this.gravityTimeoutMs : this.timeoutMs;
    const timeout = setTimeout(() => controller.abort(), timeoutMs);
    let unauthorized = false;
    try {
      const response = await this.fetcher(new URL(path, this.baseUrl), {
        method, redirect: "error", signal: controller.signal, timeoutMs,
        headers: { Accept: text ? "text/plain" : "application/json", ...(body === undefined ? {} : { "Content-Type": "application/json" }), ...(sidAtStart ? { "X-FTL-SID": sidAtStart } : {}) },
        ...(body === undefined ? {} : { body: JSON.stringify(body) }),
      });
      const raw = await readBounded(response, text ? 2_000_000 : 1_000_000);
      let data: unknown;
      try { data = raw ? JSON.parse(raw) : undefined; }
      catch { if (!text || !response.ok) throw new PiholeError("Pi-hole returned an unexpected response. Check the API URL and Pi-hole version (v6 required).", 502, "invalid_response"); }
      if (!response.ok) {
        const error = data as { error?: { message?: string; key?: string }; session?: Session } | undefined;
        if (response.status === 401 && retry && this.autoLogin && this.savedPassword !== undefined) {
          unauthorized = true;
        } else {
          const totpRequired = error?.session?.totp === true;
          if (totpRequired) this.autoLogin = false;
          throw new PiholeError(error?.error?.message ?? (totpRequired ? "Enter your password and a current authentication code." : response.status === 401 ? "Sign in to Pi-hole to continue." : `Pi-hole request failed (${response.status}).`), response.status, totpRequired ? "totp_required" : error?.error?.key ?? (response.status === 401 ? "unauthorized" : "upstream_error"));
        }
      } else {
        if (text) {
          if (!response.headers.get("content-type")?.toLowerCase().startsWith("text/plain")) invalidResponse();
          return raw as T;
        }
        if (response.status !== 204 && (!data || typeof data !== "object")) throw new PiholeError("Pi-hole returned an invalid API response.", 502, "invalid_response");
        return data as T;
      }
    } catch (error) {
      if (error instanceof PiholeError) throw error;
      throw new PiholeError(controller.signal.aborted ? "Pi-hole request timed out. Check its status before retrying an action." : "Could not reach Pi-hole. Check its URL, network, and TLS certificate.", controller.signal.aborted ? 504 : 502, controller.signal.aborted ? "timeout" : "connection_failed");
    } finally {
      clearTimeout(timeout);
    }
    if (unauthorized) {
      if (this.sid === sidAtStart) {
        this.reauth ??= this.login(this.savedPassword!).finally(() => { this.reauth = undefined; });
        await this.reauth;
      } else if (this.reauth) {
        await this.reauth;
      }
      return this.request<T>(path, method, body, false, text);
    }
    throw new PiholeError("Pi-hole request failed.");
  }
}

async function readBounded(response: Response, limit: number): Promise<string> {
  if (!response.body) return "";
  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  let output = "";
  let size = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) return output + decoder.decode();
      size += value.byteLength;
      if (size > limit) throw new PiholeError("Pi-hole response exceeded the output limit. Check the Pi-hole web interface for complete results.", 502, "response_too_large");
      output += decoder.decode(value, { stream: true });
    }
  } finally { await reader.cancel().catch(() => undefined); reader.releaseLock(); }
}
