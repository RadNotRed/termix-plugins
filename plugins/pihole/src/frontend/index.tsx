import { useCallback, useEffect, useRef, useState, type FormEvent } from "react";
import { ShieldCheck, RefreshCw, ExternalLink, LogOut } from "lucide-react";
import {
  useHosts, usePluginApi, useTabs,
  type CompanionProps, type DashboardCardProps, type HostEditorSectionProps,
  type PluginHostRecord, type TabProps, type TermixApp,
} from "@termix-ssh/plugin-sdk/frontend";
import { Button, Input, useConfirm } from "@termix-ssh/plugin-sdk/ui";
import type { Blocking, ClientCount, DomainCount, HistoryPoint, Query, Summary, SystemInfo, Versions } from "../backend/client";

interface Snapshot {
  summary: Summary; blocking: Blocking; versions: Versions | null; system: SystemInfo | null;
  lastChecked: string; canManage: boolean; allowSshUpdate: boolean; baseUrl: string; warnings: string[];
}
interface Details { topDomains: DomainCount[]; blockedDomains: DomainCount[]; topClients: ClientCount[]; queries: Query[]; history: HistoryPoint[]; warnings: string[] }
const enabled = (host?: PluginHostRecord) => host?.pluginSettings?.pihole?.enabled === true;
const number = (value?: number | null) => value == null || !Number.isFinite(value) ? "—" : value.toLocaleString(undefined, { maximumFractionDigits: 1 });
const inputClass = "rounded-md border border-input bg-background px-3 py-2 text-sm";
function errorMessage(error: unknown): string {
  const e = error as { response?: { data?: { error?: string } }; message?: string };
  return e.response?.data?.error || e.message || "Could not contact Pi-hole.";
}
function isAuthError(error: unknown) {
  const apiError = error as { code?: string; response?: { data?: { code?: string } } };
  return (apiError.response?.data?.code ?? apiError.code) === "PIHOLE_AUTH_REQUIRED";
}

async function readUpgrade(response: Response, append: (text: string) => void) {
  if (!response.ok) {
    const data = await response.json().catch(() => null) as { error?: string; code?: string } | null;
    throw Object.assign(new Error(data?.error ?? "Could not start the Pi-hole upgrade."), { code: data?.code });
  }
  if (!response.body || !response.headers.get("content-type")?.startsWith("text/event-stream")) {
    throw new Error("Termix did not return an upgrade log. Check the Pi-hole host before retrying.");
  }

  const reader = response.body.pipeThrough(new TextDecoderStream()).getReader();
  let pending = "";
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) throw new Error("The upgrade log disconnected. Check the Pi-hole host before retrying.");
      const lines = (pending + value).split("\n");
      pending = lines.pop() ?? "";
      for (const line of lines) {
        if (!line.startsWith("data: ")) continue;
        const event = JSON.parse(line.slice(6)) as { output?: string; ok?: boolean; error?: string; truncated?: boolean };
        if (event.output) append(event.output);
        if (event.ok === false) throw new Error(event.error ?? "The Pi-hole upgrade failed.");
        if (event.ok === true) {
          if (event.truncated) append("\nOutput truncated.\n");
          return;
        }
      }
    }
  } finally {
    await reader.cancel().catch(() => undefined);
    reader.releaseLock();
  }
}
export function HostSettings({ form, updateForm }: HostEditorSectionProps) {
  const values = form.pluginSettings?.pihole ?? {};
  const set = (key: string, value: unknown) => updateForm(current => ({ ...current, pluginSettings: {
    ...((current.pluginSettings ?? {}) as object), pihole: { ...((current.pluginSettings as Record<string, object> | undefined)?.pihole ?? {}), [key]: value },
  } }));
  return <div className="space-y-5 p-4">
    <div><h3 className="text-base font-semibold">Pi-hole</h3><p className="text-sm text-muted-foreground">Mark this host as a Pi-hole v6 instance. Sign in from its Pi-hole tab after saving.</p></div>
    <label className="flex items-center gap-2 text-sm"><input type="checkbox" checked={values.enabled === true} onChange={e => set("enabled", e.target.checked)} /> Enable Pi-hole</label>
    {values.enabled === true && <>
      <label className="block space-y-2 text-sm">Pi-hole web address<Input placeholder="http://192.168.1.11" value={String(values.baseUrl ?? "")} onChange={e => set("baseUrl", e.target.value)} /><span className="block text-xs text-muted-foreground">Leave blank to use this host’s address over HTTP. Include a custom port or reverse proxy path when needed. Termix’s server must be able to reach it.</span></label>
      <label className="block space-y-2 text-sm">Refresh interval (seconds)<Input type="number" min={30} max={3600} value={Number(values.pollInterval ?? 30)} onChange={e => set("pollInterval", Number(e.target.value))} /></label>
      <label className="flex items-center gap-2 text-sm"><input type="checkbox" checked={values.allowSshUpdate === true} onChange={e => set("allowSshUpdate", e.target.checked)} /> Allow software upgrades over SSH</label>
      <p className="text-xs text-muted-foreground">Upgrades require host manage access, a separate confirmation, and SSH as root or with noninteractive sudo. Container images must be updated through their deployment manager. Use this only when SSH and the web address point to the same Pi-hole.</p>
    </>}
  </div>;
}

export function PiholePanel({ host, isVisible, compact = false, fetchStream }: { host: PluginHostRecord; isVisible: boolean; compact?: boolean; fetchStream?: TermixApp["fetch"] }) {
  const api = usePluginApi();
  const tabs = useTabs();
  const confirm = useConfirm();
  const [snapshot, setSnapshot] = useState<Snapshot | null>(null);
  const [details, setDetails] = useState<Details | null>(null);
  const [error, setError] = useState("");
  const [needsLogin, setNeedsLogin] = useState(false);
  const [busy, setBusy] = useState("");
  const [output, setOutput] = useState("");
  const [upgradeLog, setUpgradeLog] = useState("");
  const [upgradeStatus, setUpgradeStatus] = useState("");
  const consoleRef = useRef<HTMLPreElement>(null);
  const [password, setPassword] = useState("");
  const [totp, setTotp] = useState("");
  const [remember, setRemember] = useState(false);
  const [duration, setDuration] = useState("300");
  const [search, setSearch] = useState("");
  const [queryLimit, setQueryLimit] = useState(15);
  const [domain, setDomain] = useState("");
  const [ruleType, setRuleType] = useState("deny");
  const [ruleKind, setRuleKind] = useState("exact");
  const [ruleRemove, setRuleRemove] = useState(false);
  const generation = useRef(0);
  const inFlight = useRef<AbortController | null>(null);
  const busyRef = useRef(false);
  const path = `/hosts/${host.id}`;
  const interval = Math.max(30, Number(host.pluginSettings?.pihole?.pollInterval) || 30) * 1000;

  const refresh = useCallback(async () => {
    if (inFlight.current) return;
    const controller = new AbortController();
    inFlight.current = controller;
    const id = generation.current;
    try {
      const { data } = await api.get<Snapshot>(`${path}/snapshot`, { signal: controller.signal });
      if (id !== generation.current) return;
      setSnapshot(data); setNeedsLogin(false); setError("");
      if (!compact) {
        try { const result = await api.get<Details>(`${path}/details`, { signal: controller.signal }); if (id === generation.current) setDetails(result.data); }
        catch (e) { if (id === generation.current) { if (isAuthError(e)) { setNeedsLogin(true); setSnapshot(null); setDetails(null); } setError(errorMessage(e)); } }
      }
    } catch (e) {
      if (id === generation.current) { setError(errorMessage(e)); if (isAuthError(e)) { setNeedsLogin(true); setSnapshot(null); setDetails(null); } }
    } finally { if (inFlight.current === controller) inFlight.current = null; }
  }, [api, path, compact]);

  useEffect(() => {
    generation.current++; setSnapshot(null); setDetails(null); setError(""); setOutput(""); setNeedsLogin(false);
    setPassword(""); setTotp("");
    return () => { generation.current++; inFlight.current?.abort(); inFlight.current = null; };
  }, [path, api]);
  const showUpgradeConsole = Boolean(upgradeStatus);
  useEffect(() => {
    if (showUpgradeConsole) consoleRef.current?.scrollIntoView?.({ block: "nearest" });
  }, [showUpgradeConsole]);
  useEffect(() => {
    const console = consoleRef.current;
    if (console) console.scrollTop = console.scrollHeight;
  }, [upgradeLog]);
  useEffect(() => {
    if (!isVisible) return;
    let stopped = false;
    let timer: ReturnType<typeof setTimeout>;
    const poll = async () => { if (!busyRef.current) await refresh(); if (!stopped) timer = setTimeout(() => void poll(), interval); };
    void poll();
    return () => { stopped = true; clearTimeout(timer); generation.current++; inFlight.current?.abort(); inFlight.current = null; };
  }, [refresh, isVisible, interval]);

  async function run(label: string, action: () => Promise<unknown>, refreshAfter = true) {
    if (busyRef.current) return;
    generation.current++;
    inFlight.current?.abort(); inFlight.current = null;
    const id = generation.current;
    busyRef.current = true; setBusy(label); setError(""); setOutput("");
    try { await action(); if (refreshAfter && id === generation.current) await refresh(); }
    catch (e) { if (id === generation.current) { setError(errorMessage(e)); if (isAuthError(e)) { setNeedsLogin(true); setSnapshot(null); setDetails(null); } } }
    finally { busyRef.current = false; setBusy(""); }
  }
  async function login(e: FormEvent) {
    e.preventDefault();
    const credential = password;
    setPassword("");
    await run("Signing in", async () => { await api.post(`${path}/login`, { password: credential, ...(totp ? { totp } : {}), remember: remember && !totp }); setTotp(""); });
  }
  async function action(kind: "gravity" | "restartDns" | "update") {
    const titles = { gravity: "Refresh blocklists?", restartDns: "Restart Pi-hole DNS?", update: "Upgrade Pi-hole software?" };
    const descriptions = { gravity: "Download subscribed blocklists and rebuild gravity. This may take several minutes.", restartDns: "DNS resolution may briefly be interrupted.", update: "Run pihole -up over SSH on this host. This changes installed software and may interrupt DNS. Confirm the web address and SSH host are the same installation." };
    if (!await confirm({ title: titles[kind], description: descriptions[kind], confirmLabel: "Continue", destructive: kind !== "gravity" })) return;
    if (kind === "update" && fetchStream) {
      await run("Upgrading Pi-hole", async () => {
        setUpgradeLog("");
        setUpgradeStatus("Checking the Pi-hole installation…");
        try {
          const response = await fetchStream(`${path}/actions`, {
            method: "POST",
            headers: { "Content-Type": "application/json", Accept: "text/event-stream" },
            body: JSON.stringify({ action: kind, confirm: true }),
          });
          setUpgradeStatus("SSH upgrade in progress…");
          await readUpgrade(response, text => setUpgradeLog(log => log + text));
          setUpgradeStatus("Upgrade complete.");
        } catch (error) {
          setUpgradeStatus("Upgrade failed.");
          setUpgradeLog(log => log + (log ? "\n" : "") + errorMessage(error));
          throw error;
        }
      });
      return;
    }
    await run(kind === "gravity" ? "Refreshing blocklists" : "Restarting DNS", async () => {
      const { data } = await api.post<{ output?: string }>(`${path}/actions`, { action: kind, confirm: true }, { timeout: 660000 });
      setOutput(data.output || "Operation completed.");
    });
  }
  async function saveRule(e: FormEvent) {
    e.preventDefault();
    if (!await confirm({ title: `${ruleRemove ? "Remove" : "Add"} ${ruleType} rule?`, description: domain, confirmLabel: ruleRemove ? "Remove" : "Add", destructive: ruleRemove })) return;
    await run("Saving rule", async () => { await api.post(`${path}/domains`, { domain, type: ruleType, kind: ruleKind, remove: ruleRemove }); setDomain(""); setOutput("Domain rule saved."); });
  }
  const matchingQueries = (details?.queries ?? []).filter(q => `${q.domain} ${q.client.name || ""} ${q.client.ip} ${q.status || ""}`.toLowerCase().includes(search.toLowerCase()));
  const visibleQueries = matchingQueries.slice(0, queryLimit);
  if (!enabled(host)) return <p className="p-4 text-sm text-muted-foreground">Enable Pi-hole in this host’s settings first.</p>;
  return <div className="h-full overflow-auto bg-background text-foreground"><div className="mx-auto max-w-7xl space-y-5 p-4">
    <div className="flex flex-wrap items-center justify-between gap-3">
      <div className="flex items-center gap-3"><ShieldCheck className="size-6 text-primary" /><div><h2 className="font-semibold">{host.name || host.ip} <span className="font-normal text-muted-foreground">/ Pi-hole</span></h2><p className="text-xs text-muted-foreground">{snapshot ? `Checked ${new Date(snapshot.lastChecked).toLocaleTimeString()}` : "DNS protection at a glance"}</p></div></div>
      <div className="flex items-center gap-2"><Button size="sm" variant="outline" disabled={!!busy} aria-label="Refresh Pi-hole" onClick={() => void refresh()}><RefreshCw className="size-4" /></Button>
        {compact && <Button size="sm" variant="outline" onClick={() => tabs.openTab(host, "pihole")}>Open dashboard</Button>}
        {snapshot && <a className="inline-flex items-center gap-1 text-sm text-primary underline" href={`${snapshot.baseUrl}admin/`} target="_blank" rel="noopener noreferrer" onClick={event => {
          event.preventDefault();
          window.open(event.currentTarget.href, "_blank", "noopener,noreferrer");
        }}>Web admin <ExternalLink className="size-3" /></a>}
        {snapshot && <Button size="sm" variant="ghost" disabled={!!busy} onClick={() => void run("Signing out", async () => { await api.post(`${path}/logout`, { forget: true }); setSnapshot(null); setDetails(null); setNeedsLogin(true); }, false)}><LogOut className="mr-1 size-4" />Sign out</Button>}
      </div>
    </div>
    {error && <div role="alert" className="rounded-md border border-destructive p-3 text-sm text-destructive">{error}{snapshot && " Displaying the last successful readings."}</div>}
    {busy && <p role="status" className="text-sm text-muted-foreground">{busy}…</p>}
    {needsLogin && <form className="mx-auto max-w-md space-y-4 rounded-lg border p-5" onSubmit={e => void login(e)}>
      <h3 className="font-semibold">Sign in to Pi-hole</h3><p className="text-sm text-muted-foreground">Use your web password or an application password from Pi-hole’s Web interface / API settings.</p>
      <label className="block space-y-1 text-sm">Password / application password<Input autoComplete="current-password" type="password" value={password} onChange={e => setPassword(e.target.value)} /></label>
      <label className="block space-y-1 text-sm">Two-factor code (if enabled)<Input inputMode="numeric" autoComplete="one-time-code" pattern="[0-9]{6}" maxLength={6} value={totp} onChange={e => { setTotp(e.target.value); if (e.target.value) setRemember(false); }} /></label>
      <label className="flex items-center gap-2 text-sm"><input type="checkbox" checked={remember} disabled={!!totp} onChange={e => setRemember(e.target.checked)} /> Remember application password for my account</label>
      <p className="text-xs text-muted-foreground">Remembered credentials are encrypted in Termix. A normal sign-in lasts for this server session. Sign out also removes the saved password. Leave the password empty if your Pi-hole has none.</p>
      <Button type="submit" disabled={!!busy}>Connect</Button>
    </form>}
    {!snapshot && !needsLogin && !error && <p role="status" className="text-sm text-muted-foreground">Connecting to Pi-hole…</p>}
    {snapshot && <>
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        <Metric label="Total queries" value={number(snapshot.summary.queries?.total)} sub="Last 24 hours" />
        <Metric label="Queries blocked" value={number(snapshot.summary.queries?.blocked)} sub={`${number(snapshot.summary.queries?.percent_blocked)}% of queries`} />
        <Metric label="Active clients" value={number(snapshot.summary.clients?.active)} sub={`${number(snapshot.summary.clients?.total)} known clients`} />
        <Metric label="Domains on blocklists" value={number(snapshot.summary.gravity?.domains_being_blocked)} sub={snapshot.summary.gravity?.last_update ? `Updated ${new Date(snapshot.summary.gravity.last_update * 1000).toLocaleString()}` : "Gravity database"} />
      </div>
      <div className="flex flex-wrap items-center gap-3 rounded-lg border p-3">
        <span className={snapshot.blocking.blocking === "enabled" ? "font-medium text-green-600 dark:text-green-400" : "font-medium text-amber-600 dark:text-amber-400"}>Blocking {snapshot.blocking.blocking}</span>
        {snapshot.blocking.timer != null && <span className="text-xs text-muted-foreground">{number(snapshot.blocking.timer)}s remaining</span>}
        {snapshot.canManage && <>
          <select aria-label="Pause duration" className={inputClass} value={duration} disabled={!!busy} onChange={e => setDuration(e.target.value)}><option value="30">30 seconds</option><option value="60">1 minute</option><option value="300">5 minutes</option><option value="3600">1 hour</option><option value="">Until enabled</option></select>
          <Button size="sm" disabled={!!busy} onClick={() => void (async () => {
            const resume = snapshot.blocking.blocking !== "enabled";
            if (!resume && duration === "" && !await confirm({ title: "Disable blocking indefinitely?", description: "DNS filtering will remain off until you enable it again.", confirmLabel: "Disable blocking" })) return;
            await run(resume ? "Enabling blocking" : "Pausing blocking", () => api.post(`${path}/blocking`, { enabled: resume, timer: resume || !duration ? null : Number(duration) }));
          })()}>{snapshot.blocking.blocking === "enabled" ? "Pause blocking" : "Enable blocking"}</Button>
        </>}
        {!snapshot.canManage && <span className="text-xs text-muted-foreground">Read only · host manage access is required for changes</span>}
      </div>
      {!compact && <>
        {details && <Activity history={details.history} />}
        <div className="grid gap-4 lg:grid-cols-3">
          <Ranked title="Top requested domains" items={(details?.topDomains ?? []).map(d => ({ name: d.domain, count: d.count }))} />
          <Ranked title="Top blocked domains" items={(details?.blockedDomains ?? []).map(d => ({ name: d.domain, count: d.count }))} />
          <Ranked title="Top clients" items={(details?.topClients ?? []).map(c => ({ name: c.name || c.ip, count: c.count }))} />
        </div>
        <section className="space-y-3 rounded-lg border p-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <h3 className="font-semibold">Recent queries</h3>
            <div className="flex flex-wrap items-center gap-2">
              <Input className="max-w-xs" placeholder="Filter domain, client or status" aria-label="Filter queries" value={search} onChange={e => setSearch(e.target.value)} />
              <label className="flex items-center gap-2 text-sm">Rows
                <select className={inputClass} value={queryLimit} onChange={e => setQueryLimit(Number(e.target.value))}>
                  {[10, 15, 20, 50, 100].map(limit => <option key={limit} value={limit}>{limit}</option>)}
                </select>
              </label>
            </div>
          </div>
          <div className="overflow-x-auto"><table className="w-full text-left text-xs"><thead><tr className="border-b text-muted-foreground"><th className="p-2">Time</th><th className="p-2">Domain</th><th className="p-2">Client</th><th className="p-2">Type</th><th className="p-2">Status</th><th className="p-2">Reply</th></tr></thead><tbody>
            {visibleQueries.map(q => <tr key={q.id} className="border-b last:border-0"><td className="whitespace-nowrap p-2">{new Date(q.time * 1000).toLocaleTimeString()}</td><td className="max-w-xs break-all p-2">{q.domain}</td><td className="p-2">{q.client.name || q.client.ip}</td><td className="p-2">{q.type}</td><td className="p-2">{q.status || "—"}</td><td className="p-2">{number(q.reply?.time == null ? null : q.reply.time * 1000)} ms</td></tr>)}
          </tbody></table></div>{visibleQueries.length === 0 && <p className="text-sm text-muted-foreground">{search ? "No matching queries." : "No recent queries available."}</p>}
        </section>
        {snapshot.canManage && <section className="space-y-3 rounded-lg border p-4"><h3 className="font-semibold">Domain rules</h3><form className="flex flex-wrap gap-2" onSubmit={e => void saveRule(e)}>
          <Input className="min-w-48 flex-1" aria-label="Domain or regular expression" placeholder="example.com or regular expression" value={domain} onChange={e => setDomain(e.target.value)} required maxLength={4096} />
          <select className={inputClass} aria-label="Rule list" value={ruleType} onChange={e => setRuleType(e.target.value)}><option value="deny">Deny</option><option value="allow">Allow</option></select>
          <select className={inputClass} aria-label="Rule kind" value={ruleKind} onChange={e => setRuleKind(e.target.value)}><option value="exact">Exact</option><option value="regex">Regex</option></select>
          <select className={inputClass} aria-label="Rule operation" value={String(ruleRemove)} onChange={e => setRuleRemove(e.target.value === "true")}><option value="false">Add rule</option><option value="true">Remove rule</option></select>
          <Button type="submit" disabled={!!busy}>Save rule</Button>
        </form></section>}
        <section className="space-y-4 rounded-lg border p-4"><h3 className="font-semibold">System &amp; versions</h3>
          <div className="flex flex-wrap gap-6 text-sm"><span>Uptime: {snapshot.system ? `${number(snapshot.system.uptime / 86400)} days` : "—"}</span><span>CPU: {number(snapshot.system?.cpu?.["%cpu"])}%</span><span>RAM: {number(snapshot.system?.memory?.ram?.["%used"])}%</span><span>DNS queries / second: {number(snapshot.summary.queries?.frequency)}</span></div>
          <div className="grid gap-3 sm:grid-cols-3">{(["core", "web", "ftl"] as const).map(key => {
            const v = snapshot.versions?.[key]; const update = v?.remote?.version && v.local?.version && v.remote.version !== v.local.version;
            return <div key={key} className="rounded-md bg-muted p-3 text-sm"><span className="font-medium">{key === "ftl" ? "FTL" : key === "web" ? "Web interface" : "Pi-hole core"}</span><p>{v?.local?.version || "Unavailable"}</p><p className="text-xs text-muted-foreground">{update ? `Available: ${v.remote.version}` : v?.remote?.version ? "Matches latest reported version" : "Latest version unavailable"}</p></div>;
          })}</div>
          {snapshot.versions?.docker?.local && <p className="text-sm text-muted-foreground">Docker {snapshot.versions.docker.local} · update the image through your deployment manager.</p>}
          {snapshot.canManage && <div className="flex flex-wrap gap-2"><Button variant="outline" disabled={!!busy} onClick={() => void action("gravity")}>Refresh blocklists</Button><Button variant="outline" disabled={!!busy} onClick={() => void action("restartDns")}>Restart DNS</Button>{fetchStream && snapshot.allowSshUpdate && !snapshot.versions?.docker?.local && <Button variant="outline" disabled={!!busy || !snapshot.versions} onClick={() => void action("update")}>Upgrade Pi-hole over SSH</Button>}</div>}
        </section>
      </>}
    </>}
    {showUpgradeConsole && <section className="space-y-2 rounded-lg border p-4">
      <h3 className="font-semibold">SSH upgrade console</h3>
      <p role="status" className="text-sm text-muted-foreground">{upgradeStatus}</p>
      <pre ref={consoleRef} tabIndex={0} aria-label="SSH upgrade output" className="max-h-64 min-h-20 overflow-auto whitespace-pre-wrap break-all rounded-md bg-muted p-3 text-xs">{upgradeLog.replace(/\x1B\[[0-?]*[ -/]*[@-~]/g, "").replace(/\r\n?/g, "\n")}</pre>
    </section>}
    {snapshot && [...snapshot.warnings, ...(details?.warnings ?? [])].map((warning, i) => <p key={i} className="text-xs text-muted-foreground">{warning}</p>)}
    {output && <details open className="rounded-lg border p-3"><summary className="cursor-pointer text-sm font-medium">Operation output</summary><pre className="mt-2 max-h-64 overflow-auto whitespace-pre-wrap break-all text-xs">{output}</pre></details>}
  </div></div>;
}

function Metric({ label, value, sub }: { label: string; value: string; sub: string }) {
  return <div className="rounded-lg border bg-card p-4"><p className="text-xs text-muted-foreground">{label}</p><p className="my-1 text-2xl font-semibold tabular-nums">{value}</p><p className="text-xs text-muted-foreground">{sub}</p></div>;
}
function Ranked({ title, items }: { title: string; items: { name: string; count: number }[] }) {
  const max = Math.max(1, ...items.map(item => item.count));
  return <section className="space-y-3 rounded-lg border p-4"><h3 className="text-sm font-semibold">{title}</h3>{items.length ? items.map(item => <div key={item.name} className="space-y-1"><div className="flex justify-between gap-3 text-xs"><span className="truncate" title={item.name}>{item.name}</span><span>{number(item.count)}</span></div><div className="h-1 rounded bg-muted"><div className="h-1 rounded bg-primary" style={{ width: `${item.count / max * 100}%` }} /></div></div>) : <p className="text-xs text-muted-foreground">No data available.</p>}</section>;
}
export function Activity({ history }: { history: HistoryPoint[] }) {
  if (history.length < 2) return null;
  const max = Math.max(1, ...history.map(p => p.total));
  const points = (key: "total" | "blocked") => history.map((p, i) => `${i / (history.length - 1) * 1000},${100 - (p[key] || 0) / max * 95}`).join(" ");
  return <section className="rounded-lg border p-4"><div className="flex justify-between gap-3"><h3 className="text-sm font-semibold">Query activity · last 24 hours</h3><span className="text-xs text-muted-foreground">Total (blue) · blocked (red)</span></div><svg className="mt-3 h-32 w-full" viewBox="0 0 1000 105" preserveAspectRatio="none" role="img" aria-label="DNS queries over time, total queries in blue and blocked queries in red"><polyline fill="none" stroke="#3b82f6" strokeWidth="2" vectorEffect="non-scaling-stroke" points={points("total")} /><polyline fill="none" stroke="#ef4444" strokeWidth="2" vectorEffect="non-scaling-stroke" points={points("blocked")} /></svg><div className="flex justify-between text-xs text-muted-foreground"><span>{new Date(history[0]!.timestamp * 1000).toLocaleTimeString()}</span><span>{new Date(history[history.length - 1]!.timestamp * 1000).toLocaleTimeString()}</span></div></section>;
}
function Companion({ host, isVisible }: CompanionProps) { return host ? <PiholePanel key={host.id} host={host} isVisible={isVisible} compact /> : null; }
function CardRow({ host, isVisible, open }: { host: PluginHostRecord; isVisible: boolean; open: () => void }) {
  const api = usePluginApi();
  const [text, setText] = useState("Connecting…");
  useEffect(() => {
    if (!isVisible) return;
    let cancelled = false;
    let timer: ReturnType<typeof setTimeout>;
    const poll = async () => {
      try { const { data } = await api.get<Snapshot>(`/hosts/${host.id}/snapshot`); if (!cancelled) setText(`${data.blocking.blocking} · ${number(data.summary.queries.total)} queries · ${number(data.summary.queries.percent_blocked)}% blocked`); }
      catch (e) { if (!cancelled) setText(isAuthError(e) ? "Sign in to Pi-hole" : errorMessage(e)); }
      if (!cancelled) timer = setTimeout(() => void poll(), 30000);
    };
    void poll(); return () => { cancelled = true; clearTimeout(timer); };
  }, [api, host.id, isVisible]);
  return <button className="flex w-full items-center justify-between gap-4 border-b px-4 py-3 text-left text-sm last:border-0 hover:bg-muted" onClick={open}><span className="font-medium">{host.name || host.ip}</span><span className="text-xs text-muted-foreground">{text}</span></button>;
}
function Card({ isVisible }: DashboardCardProps) {
  const tabs = useTabs();
  const { hosts } = useHosts(); const nodes = hosts.filter(enabled);
  return <div className="h-full overflow-auto">{nodes.length ? nodes.map(host => <CardRow key={host.id} host={host} isVisible={isVisible} open={() => tabs.openTab(host, "pihole")} />) : <p className="p-4 text-sm text-muted-foreground">Enable Pi-hole on a host to see it here.</p>}</div>;
}
export function activate(app: TermixApp) {
  app.registerHostEditorSection({ id: "pihole", group: "top", titleKey: "title", icon: ShieldCheck, order: 90, component: HostSettings });
  function Tab({ host, isVisible }: TabProps) {
    return host ? <PiholePanel key={host.id} host={host} isVisible={isVisible} fetchStream={app.fetch} /> : null;
  }
  app.registerTab("pihole", Tab, { icon: ShieldCheck, titleKey: "title", requiresHost: true, noHostMessageKey: "noHost", restore: enabled });
  app.registerHostAction({ id: "pihole", titleKey: "title", icon: ShieldCheck, kind: "open", order: 95, tabType: "pihole", when: enabled });
  app.registerCompanion("pihole-status", Companion, { titleKey: "title", icon: ShieldCheck, order: 95, when: (_tab, host) => enabled(host), useDefaults: () => ({ side: "bottom", size: 320, open: false }) });
  app.registerDashboardCard({ id: "piholes", titleKey: "card.title", defaultPanel: "main", defaultHeight: 200, frame: "framed", component: Card });
}
