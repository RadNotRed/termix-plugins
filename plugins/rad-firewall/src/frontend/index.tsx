import { SelectField, SwitchRow } from "@termix-ssh/plugin-sdk/ui";
const opts = (values: string[]) =>
  values.map((value) => ({ value, label: value }));
import { useState, useEffect, useRef } from "react";
import {
  Shield,
  Lock,
  RefreshCw,
  Plus,
  ArrowDown,
  ArrowUp,
  Trash2,
  Pencil,
  Copy,
  Download,
  Upload,
  History,
  Search,
  Undo2,
  Check,
} from "lucide-react";
import {
  usePluginApi,
  type TermixApp,
  type TabProps,
  type PluginHostRecord,
} from "@termix-ssh/plugin-sdk/frontend";
import {
  key,
  parse,
  change,
  template,
  unpack,
  diff,
  type Table,
  type Snapshot,
  type Rule,
} from "../model";
import { styles } from "./styles";
const enabled = (h?: PluginHostRecord) =>
  h?.pluginSettings?.["rad-firewall"]?.enabled === true;
function download(name: string, content: string) {
  const a = document.createElement("a");
  a.href = URL.createObjectURL(new Blob([content], { type: "text/plain" }));
  a.download = name;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(a.href), 30000);
}
const empty: Snapshot = {
  text: "",
  live: "",
  revision: "",
  path: "",
  backups: [],
};
type Listing = {
  guests?: { id: string; name: string }[];
  discoveryError?: string;
  host: string;
  version: string;
  tables: Table[];
  edit: boolean;
  pending?: string;
};
function countdown(ms: number) {
  return Math.max(0, Math.ceil((ms - Date.now()) / 1000));
}
function Trial({
  until,
  resolve,
}: {
  until: number;
  resolve: (op: string) => void;
}) {
  const [n, set] = useState(countdown(until));
  useEffect(() => {
    const timer = setInterval(() => set(countdown(until)), 500);
    return () => clearInterval(timer);
  }, [until]);
  return (
    <div className="notice">
      <strong>
        {n ? "Trial active · " + n + "s remaining" : "Trial deadline reached"}
      </strong>
      <p>
        Test a new connection and the affected services before keeping this
        policy. Closing the tab leaves rollback armed.
      </p>
      {n > 0 ? (
        <>
          <button onClick={() => resolve("undo")}>Roll back now</button>{" "}
          <button className="primary" onClick={() => resolve("keep")}>
            Keep changes
          </button>
        </>
      ) : (
        <button onClick={() => resolve("refresh")}>Reload live policy</button>
      )}
    </div>
  );
}
function Builder({
  item,
  chains,
  save,
  cancel,
}: {
  item: Partial<Rule>;
  chains: string[];
  save: (chain: string, value: string) => void;
  cancel: () => void;
}) {
  const [chain, setChain] = useState(item.chain || chains[0]),
    [source, src] = useState(""),
    [proto, protocol] = useState("tcp"),
    [port, ports] = useState(""),
    [action, verdict] = useState("accept"),
    [raw, setRaw] = useState(item.text ?? ""),
    [advanced, mode] = useState(!!item.text),
    [label, comment] = useState(""),
    [iface, setIface] = useState("");
  const values = port.split(",").map((s) => s.trim());
  const valid = values.every((v) => {
    const p = v.split("-").map(Number);
    return (
      /^\d{1,5}(-\d{1,5})?$/.test(v) &&
      p.every((n) => n > 0 && n < 65536) &&
      p[0] <= p.at(-1)!
    );
  });
  const value = advanced
    ? raw
    : [
        iface && "iifname " + JSON.stringify(iface),
        source && (source.includes(":") ? "ip6" : "ip") + " saddr " + source,
        proto +
          " dport " +
          (values.length > 1 ? "{ " + values.join(", ") + " }" : port),
        "counter",
        action,
        label && "comment " + JSON.stringify(label),
      ]
        .filter(Boolean)
        .join(" ");
  return (
    <section className="builder">
      <div className="row">
        <h3>{item.text ? "Edit rule" : "Add rule"}</h3>
        {!item.text && (
          <button
            onClick={() => {
              if (!advanced) setRaw(value);
              mode(!advanced);
            }}
          >
            {advanced ? "Guided" : "Native expression"}
          </button>
        )}
      </div>
      <div className="fields">
        <SelectField
          label="Chain"
          value={chain}
          onChange={setChain}
          options={opts(chains)}
          disabled={!!item.text}
        />
        {advanced ? (
          <label style={{ gridColumn: "1/-1" }}>
            nft expression
            <input
              autoFocus
              value={raw}
              onChange={(e) => setRaw(e.target.value)}
            />
          </label>
        ) : (
          <>
            <label>
              Source IP or CIDR
              <input
                value={source}
                placeholder="Any source"
                onChange={(e) => src(e.target.value.trim())}
              />
            </label>
            <label>
              Inbound interface
              <input
                value={iface}
                placeholder="Any interface"
                onChange={(e) => setIface(e.target.value)}
              />
            </label>
            <SelectField
              label="Protocol"
              value={proto}
              onChange={protocol}
              options={opts(["tcp", "udp"])}
              disabled={false}
            />
            <label>
              Destination ports
              <input
                placeholder="22, 80, 8000-8100"
                value={port}
                onChange={(e) => ports(e.target.value)}
              />
            </label>
            <SelectField
              label="Action"
              value={action}
              onChange={verdict}
              options={opts(["accept", "drop", "reject"])}
              disabled={false}
            />
            <label>
              Comment
              <input value={label} onChange={(e) => comment(e.target.value)} />
            </label>
          </>
        )}
      </div>
      <pre>{value}</pre>
      <div className="row">
        <span>
          {!item.text &&
            "Appends to the chain. Move above any matching drop rule."}
        </span>
        <button onClick={cancel}>Cancel</button>
        <button
          className="primary"
          disabled={
            !chain ||
            !value.trim() ||
            /[\r\n]/.test(value) ||
            (!advanced && (!valid || !/^[\da-fA-F:./]*$/.test(source)))
          }
          onClick={() => save(chain, value)}
        >
          Stage rule
        </button>
      </div>
    </section>
  );
}
export function Panel({ host }: { host: PluginHostRecord }) {
  const api = usePluginApi();
  const [ct, target] = useState(""),
    [list, setList] = useState<Listing>(),
    [table, select] = useState<Table>(),
    [snapshot, snap] = useState(empty),
    [draft, setDraft] = useState(""),
    [tab, show] = useState("Rules"),
    [busy, working] = useState(""),
    [error, fail] = useState(""),
    [info, tell] = useState(""),
    [search, filter] = useState(""),
    [form, build] = useState<Partial<Rule>>(),
    [newTable, create] = useState(""),
    [persist, saveBoot] = useState(false),
    [review, preview] = useState(false),
    [trial, arm] = useState<{ id: string; until: number }>(),
    [stack, remember] = useState<string[]>([]);
  // The panel is mounted once per host tab. No shared cache or browser storage.
  const cache = useRef(new Map<string, { value: Snapshot; at: number }>());
  const [sampledAt, setSampledAt] = useState(0);
  const file = useRef<HTMLInputElement>(null);
  const cts = list?.guests ?? [];
  const dirty = draft !== snapshot.text || !!form,
    editable =
      !!list?.edit && !!table && !table.locked && !trial && !list.pending;
  const { rules, chains } = parse(draft);
  async function call(op: string, params: object = {}) {
    const { data } = await api.post(
      "/hosts/" + host.id,
      { op, ct, family: table?.family, name: table?.name, ...params },
      { timeout: 50000 },
    );
    return data as any;
  }
  async function task(label: string, fn: () => Promise<void>) {
    working(label);
    fail("");
    tell("");
    try {
      await fn();
    } catch (e: any) {
      fail(e?.response?.data?.error || e?.message || "Request failed");
    } finally {
      working("");
    }
  }
  function reset() {
    build(undefined);
    preview(false);
    saveBoot(false);
    filter("");
    remember([]);
    show("Rules");
    tell("");
    fail("");
  }
  function cacheKey(t: Table, c: string) {
    return JSON.stringify([host.id, c, t.family, t.name]);
  }
  function display(t: Table, value: Snapshot, at: number) {
    reset();
    select(t);
    snap(value);
    setSampledAt(at);
    setDraft(value.text || template(t));
    if (!value.text) show("Editor");
  }
  async function open(t: Table, c = ct, creating = false) {
    const id = cacheKey(t, c);
    const saved = cache.current.get(id);
    if (saved && !creating) {
      display(t, saved.value, saved.at);
      return;
    }
    const value: Snapshot = await call("read", {
      ct: c,
      family: t.family,
      name: t.name,
    });
    if (!value.text && !creating)
      throw Error("This table disappeared. Refresh the target.");
    const at = Date.now();
    if (value.text) {
      // Bound memory even when several very large tables are read on demand.
      if (cache.current.size >= 32)
        cache.current.delete(cache.current.keys().next().value!);
      cache.current.set(id, { value, at });
    }
    display(t, value, at);
  }
  async function refresh(c = ct, preferred = table) {
    cache.current.clear();
    const {
      snapshots = {},
      ...v
    }: Listing & { snapshots?: Record<string, Snapshot> } = await call("list", {
      ct: c,
    });
    const at = Date.now();
    for (const t of v.tables) {
      const value = snapshots[key(t)];
      if (value?.text) cache.current.set(cacheKey(t, c), { value, at });
    }
    target(c);
    reset();
    select(undefined);
    snap(empty);
    setDraft("");
    setList(v);
    const next =
      v.tables.find((t) => preferred && key(t) === key(preferred)) ||
      v.tables.find((t) => !t.locked) ||
      v.tables[0];
    if (next) await open(next, c);
  }
  useEffect(() => {
    const entries = cache.current;
    void task("Connecting", () => refresh());
    return () => entries.clear();
  }, []);
  function stage(s: string) {
    remember((old) => [...old.slice(-29), draft]);
    setDraft(s);
    preview(false);
    build(undefined);
    fail("");
    tell("");
  }
  function save(chain: string, value: string) {
    stage(
      change(draft, form?.line ?? chains[chain], value, form?.text ? 1 : 0),
    );
    filter("");
  }
  function move(a: Rule, b: Rule) {
    const lines = draft.split("\n");
    [lines[a.line], lines[b.line]] = [lines[b.line], lines[a.line]];
    stage(lines.join("\n"));
  }
  function check(op: string) {
    void task(
      op === "apply" ? "Starting trial" : "Checking syntax",
      async () => {
        if (op === "apply") cache.current.clear();
        const v = await call(op, {
          text: draft,
          revision: snapshot.revision,
          persist,
        });
        if (op === "apply") {
          arm({ id: v.id, until: Date.now() + v.seconds * 1000 });
          preview(false);
          build(undefined);
        } else {
          preview(true);
          tell("Candidate and rollback passed nft validation.");
        }
      },
    );
  }
  function resolve(op: string) {
    void task("Checking live policy", async () => {
      if (op !== "refresh") await call(op, { id: trial?.id });
      arm(undefined);
      await refresh();
      tell(
        op === "keep"
          ? "Changes kept."
          : op === "undo"
            ? "Original table restored."
            : "Live rules refreshed.",
      );
    });
  }
  const name = table ? key(table) : "";
  return (
    <main className="fw">
      <style>{styles}</style>
      <header>
        <div className="brand">
          <Shield size={24} />
          <div>
            <h2>Rad Firewall</h2>
            <small>
              {list?.host || host.ip} · {list?.version || "nftables via SSH"}
            </small>
          </div>
        </div>
        <div className="row">
          {(cts.length > 0 || ct !== "") && (
            <SelectField
              label="Target"
              value={ct || "host"}
              disabled={!!busy || dirty || !!trial}
              onChange={(v) =>
                task("Switching target", () => refresh(v === "host" ? "" : v))
              }
              options={[
                { value: "host", label: "SSH host" },
                ...cts.map(({ id, name }) => ({
                  value: id,
                  label: name ? "CT " + id + " · " + name : "CT " + id,
                })),
              ]}
            />
          )}
          <button
            disabled={!!busy || dirty || !!trial}
            onClick={() => task("Refreshing", () => refresh())}
          >
            <RefreshCw />
            Refresh
          </button>
          <button
            disabled={!list || !!busy}
            onClick={() =>
              task("Exporting", async () =>
                download(
                  list!.host + "-ruleset.nft",
                  (await call("export")).raw,
                ),
              )
            }
          >
            <Download />
            Export all
          </button>
        </div>
      </header>
      {list?.discoveryError && <p role="alert">{list.discoveryError}</p>}
      {busy && (
        <div className="progress" role="status">
          {busy}…
        </div>
      )}
      {error && (
        <pre role="alert" className="warning">
          {error}
        </pre>
      )}
      {info && <div className="success">{info}</div>}
      <fieldset disabled={!!busy}>
        <div className="layout">
          <aside>
            <h4>Tables · {list?.tables.length || 0}</h4>
            {list?.tables.map((t) => (
              <button
                key={key(t)}
                aria-label={key(t)}
                className={name === key(t) ? "chosen" : ""}
                disabled={dirty || !!trial}
                onClick={() => {
                  const hit = cache.current.get(cacheKey(t, ct));
                  if (hit) display(t, hit.value, hit.at);
                  else void task("Reading policy", () => open(t));
                }}
              >
                <span className="family">{t.family}</span>
                <span>{t.name}</span>
                {t.locked && <Lock />}
              </button>
            ))}
            {list?.edit && !trial && !list.pending && (
              <div className="new">
                <input
                  placeholder="New inet table"
                  aria-label="New inet table"
                  value={newTable}
                  onChange={(e) => create(e.target.value)}
                />
                <button
                  disabled={
                    dirty ||
                    !/^custom_[a-zA-Z0-9_]{1,56}$/.test("custom_" + newTable) ||
                    list.tables.some(
                      (t) => key(t) === "inet custom_" + newTable,
                    )
                  }
                  onClick={() =>
                    task("Creating draft", () =>
                      open(
                        {
                          family: "inet",
                          name: "custom_" + newTable,
                          locked: false,
                        },
                        ct,
                        true,
                      ),
                    )
                  }
                >
                  <Plus />
                  New table
                </button>
                <small>Names start with custom_</small>
              </div>
            )}
          </aside>
          <article>
            {list?.pending && !trial && (
              <div className="notice">
                Trial in progress on {list.pending}. Return to the original tab
                or wait 90 seconds and refresh.
              </div>
            )}
            {trial && <Trial until={trial.until} resolve={resolve} />}
            {table && (
              <>
                <div className="row heading">
                  <div>
                    <h2>{table.name}</h2>
                    <small>
                      {table.family} · {Object.keys(chains).length} chains ·{" "}
                      {rules.length} rules · Snapshot{" "}
                      {new Date(sampledAt).toLocaleTimeString()}
                    </small>
                  </div>
                  <span className={"pill " + (dirty ? "edited" : "")}>
                    {trial
                      ? "Trial"
                      : dirty
                        ? "Draft"
                        : editable
                          ? "Editable"
                          : "Read only"}
                  </span>
                </div>
                {table.locked && (
                  <p>
                    <Lock /> System or manager-owned table. Edit its source
                    service to change these rules.
                  </p>
                )}
                {!list?.edit && !table.locked && (
                  <p>
                    Editing is disabled in this host’s Rad Firewall settings.
                  </p>
                )}
                <nav>
                  {["Rules", "Editor", "Live counters", "Backups"].map((x) => (
                    <button
                      key={x}
                      className={tab === x ? "active" : ""}
                      disabled={!!form}
                      onClick={() => show(x)}
                    >
                      {x}
                    </button>
                  ))}
                </nav>
                {tab === "Rules" && (
                  <>
                    <div className="row tools">
                      <Search />
                      <input
                        aria-label="Search rules"
                        placeholder="Filter by chain, source, port or verdict"
                        value={search}
                        onChange={(e) => filter(e.target.value)}
                      />
                      {editable && (
                        <button
                          disabled={!!form || !Object.keys(chains).length}
                          onClick={() => {
                            preview(false);
                            build({});
                          }}
                        >
                          <Plus />
                          Add rule
                        </button>
                      )}
                    </div>
                    {form && (
                      <Builder
                        item={form}
                        chains={Object.keys(chains)}
                        save={save}
                        cancel={() => build(undefined)}
                      />
                    )}
                    {!rules.length && (
                      <p>
                        Use the editor for chain definitions, policies, sets and
                        maps.
                      </p>
                    )}
                    {rules.map((r, i) => {
                      if (
                        !(r.chain + " " + r.text)
                          .toLowerCase()
                          .includes(search.toLowerCase())
                      )
                        return null;
                      const verdict =
                        r.text.match(
                          /\b(accept|drop|reject|jump|return|dnat|snat|masquerade)\b/,
                        )?.[1] || "rule";
                      return (
                        <div className="rule" key={r.line}>
                          <div>
                            <small>
                              {r.chain} · {i + 1}
                            </small>{" "}
                            <b className={verdict}>{verdict}</b>
                            <code>{r.text}</code>
                          </div>
                          {editable && !form && (
                            <div className="buttons">
                              <button
                                title="Move up"
                                disabled={rules[i - 1]?.chain !== r.chain}
                                onClick={() => move(r, rules[i - 1])}
                              >
                                <ArrowUp />
                              </button>
                              <button
                                title="Move down"
                                disabled={rules[i + 1]?.chain !== r.chain}
                                onClick={() => move(r, rules[i + 1])}
                              >
                                <ArrowDown />
                              </button>
                              <button
                                title="Duplicate"
                                onClick={() =>
                                  stage(change(draft, r.line, r.text))
                                }
                              >
                                <Copy />
                              </button>
                              <button
                                title="Edit"
                                onClick={() => {
                                  preview(false);
                                  build(r);
                                }}
                              >
                                <Pencil />
                              </button>
                              <button
                                title="Remove from draft"
                                onClick={() =>
                                  stage(change(draft, r.line, "", 1))
                                }
                              >
                                <Trash2 />
                              </button>
                            </div>
                          )}
                        </div>
                      );
                    })}
                  </>
                )}
                {tab === "Editor" && (
                  <textarea
                    aria-label="Native nftables policy"
                    spellCheck={false}
                    readOnly={!editable}
                    value={draft}
                    onFocus={() => remember((a) => [...a.slice(-29), draft])}
                    onChange={(e) => {
                      setDraft(e.target.value);
                      preview(false);
                      tell("");
                    }}
                  />
                )}
                {tab === "Live counters" && (
                  <>
                    <p>
                      Last live snapshot, including packet and byte counters
                      where configured. Refresh to resample.
                    </p>
                    <pre>{snapshot.live}</pre>
                  </>
                )}
                {tab === "Backups" && (
                  <>
                    <p>
                      Automatic snapshots on this host, captured before each
                      trial. Loading a snapshot stages it for review.
                    </p>
                    {snapshot.backups.map((file) => (
                      <div className="row rule" key={file}>
                        <code>{file}</code>
                        <button
                          disabled={!editable}
                          onClick={() =>
                            task("Loading backup", async () => {
                              stage(
                                unpack(
                                  (await call("backup", { file })).text,
                                  table,
                                ),
                              );
                              show("Editor");
                            })
                          }
                        >
                          <History />
                          Load
                        </button>
                      </div>
                    ))}
                    {!snapshot.backups.length && <p>No snapshots yet.</p>}
                  </>
                )}
                {!trial && (
                  <>
                    <div className="row tools">
                      <button
                        onClick={() => download(table.name + ".nft", draft)}
                      >
                        <Download />
                        Export table
                      </button>
                      {editable && (
                        <>
                          <input
                            type="file"
                            hidden
                            ref={file}
                            accept=".nft,.txt,.conf"
                            onChange={(e) => {
                              const f = e.target.files?.[0];
                              e.target.value = "";
                              if (f)
                                void task("Reading file", async () => {
                                  if (f.size > 4 * 1024 * 1024)
                                    throw Error("Maximum 4 MiB per file.");
                                  const policy = unpack(await f.text(), table);
                                  if (new Blob([policy]).size > 49152)
                                    throw Error(
                                      "Selected table exceeds 48 KiB.",
                                    );
                                  stage(policy);
                                  tell(
                                    "Loaded only " +
                                      key(table) +
                                      " into the draft.",
                                  );
                                  show("Editor");
                                });
                            }}
                          />
                          <button
                            disabled={!!form}
                            onClick={() => file.current?.click()}
                          >
                            <Upload />
                            Load file
                          </button>
                          {dirty && !form && (
                            <>
                              <button
                                disabled={!stack.length || !!form}
                                onClick={() => {
                                  setDraft(stack.at(-1)!);
                                  remember(stack.slice(0, -1));
                                  preview(false);
                                  tell("");
                                }}
                              >
                                <Undo2 />
                                Undo
                              </button>
                              <button
                                onClick={() => {
                                  reset();
                                  setDraft(snapshot.text);
                                  if (!snapshot.text) select(undefined);
                                }}
                              >
                                Discard
                              </button>
                              <button
                                className="primary"
                                disabled={!!form}
                                onClick={() => check("validate")}
                              >
                                <Check />
                                Review changes
                              </button>
                            </>
                          )}
                        </>
                      )}
                    </div>
                    {dirty && !form && editable && (
                      <section className="review">
                        <h3>Deployment</h3>
                        {snapshot.path ? (
                          <SwitchRow
                            label="Save at startup"
                            description={
                              "Also replace " +
                              snapshot.path +
                              " after confirmation"
                            }
                            checked={persist}
                            disabled={!!busy}
                            onChange={(value) => {
                              saveBoot(value);
                              preview(false);
                              tell("");
                            }}
                          />
                        ) : (
                          <p>
                            Runtime only. No dedicated startup file detected.
                            Export this table to save a portable copy.
                          </p>
                        )}
                        {review && (
                          <>
                            <pre>
                              {diff(snapshot.text, draft).map((s, i) => (
                                <div
                                  key={i}
                                  className={
                                    s.startsWith("+")
                                      ? "accept"
                                      : s.startsWith("-")
                                        ? "drop"
                                        : ""
                                  }
                                >
                                  {s}
                                </div>
                              ))}
                            </pre>
                            <p>
                              Replace this entire table on {list?.host}.
                              Counters and dynamic state can reset. SSH may
                              disconnect. The host restores the previous table
                              after 90 seconds unless you confirm.
                            </p>
                            <button
                              className="primary"
                              onClick={() => check("apply")}
                            >
                              Start 90-second trial
                            </button>
                          </>
                        )}
                      </section>
                    )}
                  </>
                )}
              </>
            )}
          </article>
        </div>
      </fieldset>
    </main>
  );
}
export function activate(app: TermixApp) {
  function Tab({ host }: TabProps) {
    return host ? <Panel key={host.id} host={host} /> : null;
  }
  app.registerTab("rad-firewall", Tab, {
    icon: Shield,
    titleKey: "title",
    requiresHost: true,
    noHostMessageKey: "noHost",
    restore: enabled,
  });
  app.registerHostAction({
    id: "rad-firewall",
    titleKey: "title",
    icon: Shield,
    kind: "open",
    order: 96,
    tabType: "rad-firewall",
    when: enabled,
  });
}
