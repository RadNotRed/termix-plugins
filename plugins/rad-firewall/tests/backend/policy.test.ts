import { it, expect, vi } from "vitest";
import { command, activate, execute } from "../../src/backend/index";
import { parse, change, unpack, diff } from "../../src/model";
import { PassThrough } from "node:stream";
const table = { family: "inet", name: "test", locked: false };
const content =
  "table inet test {\n chain input {\n type filter hook input priority 0; policy accept;\n tcp dport 22 accept\n counter drop\n }\n}\n";
it("restricts containers to explicitly configured numbers", () => {
  for (const ct of [1, "100; id", "120\n", "1000", "002", "abc", null])
    expect(() => command({ op: "list", ct }, "100, 120", false)).toThrow();
  expect(command({ op: "list", ct: "120" }, "100, 120", false)).toContain(
    "pct exec 120 --",
  );
});
it("rejects writes and unknown operations before SSH", () => {
  for (const op of ["apply", "keep", "undo", "validate", "shell"])
    expect(() => command({ op, ct: "" }, "", false)).toThrow();
  expect(() => command({ op: "shell", ct: "" }, "", true)).toThrow();
});
it("keeps raw input out of shell syntax and limits size", () => {
  const text = '$(touch /tmp/unwanted); echo "hello"';
  expect(command({ op: "validate", ct: "", text }, "", true)).not.toContain(
    text,
  );
  expect(() =>
    command({ op: "validate", ct: "", text: "a".repeat(80000) }, "", true),
  ).toThrow();
});
it("blocks non-owners even with management access", async () => {
  let handle: any;
  const ctx = {
    settings: { onValidate: vi.fn(), getHost: vi.fn(async () => true) },
    currentActor: () => 1,
    hosts: { checkAccess: async () => ({ hasAccess: true, isOwner: false }) },
    ssh: { connect: vi.fn() },
    http: { router: () => ({ post: (_: string, fn: any) => (handle = fn) }) },
  };
  await activate(ctx as any);
  const res = { status: vi.fn().mockReturnThis(), set: vi.fn(), json: vi.fn() };
  await handle({ params: { id: "4" }, body: { op: "list", ct: "" } }, res);
  expect(res.status).toHaveBeenCalledWith(403);
  expect(ctx.ssh.connect).not.toHaveBeenCalled();
});
it("closes the SSH session after invalid output", async () => {
  const dispose = vi.fn();
  const client = {
    exec: (_: string, cb: any) => {
      const ch = Object.assign(new PassThrough(), {
        stderr: new PassThrough(),
      });
      cb(null, ch);
      ch.write("bad");
      ch.emit("close", 0);
    },
  };
  await expect(
    execute(
      { ssh: { connect: async () => ({ client, dispose }) } } as any,
      1,
      "sample",
    ),
  ).rejects.toThrow(/Invalid/);
  expect(dispose).toHaveBeenCalledOnce();
});
it("preserves the chain header and supports insert, delete and review", () => {
  const { chains, rules } = parse(content);
  expect(rules).toHaveLength(2);
  const added = change(content, chains.input, "udp dport 53 accept");
  expect(parse(added).rules.at(-1)?.text).toEqual("udp dport 53 accept");
  expect(change(added, chains.input, "", 1)).toEqual(content);
  expect(diff(content, added).join("")).toContain("+ \t\tudp");
});
it("loads a single persistent table and rejects a mismatched family", () => {
  expect(
    unpack("table inet test\ndelete table inet test\n" + content, table),
  ).toEqual(content);
  expect(() => unpack(content, { ...table, family: "ip" })).toThrow();
});
it("imports just the selected table from a full ruleset", () => {
  const all = "table ip nat {\n}\n" + content + "table inet another {\n}\n";
  expect(unpack(all, table)).toEqual(content);
  expect(() => unpack(all + content, table)).toThrow();
});

import { inventory, inventoryCommand } from "../../src/backend/inventory";
import manifest from "../../manifest.json";
const rows =
  "VMID Status Lock Name\n120 running media\n121 stopped offline\n100 running backup dns\n201 running resolver\n";
it("uses Termix native host defaults and keeps explicit CT restrictions local", () => {
  const config = manifest.contributes.settings.host;
  expect(config.enableKey).toBe("enabled");
  expect(config.fields.filter((f) => f.defaultable).map((f) => f.key)).toEqual([
    "discover",
    "edit",
  ]);
  expect(config.fields.find((f) => f.key === "edit")?.default).toBe(false);
  expect(config.fields.every((f) => !("hidden" in f))).toBe(true);
});
it("parses only running guests, handles locks, and respects per-node restrictions", () => {
  expect(inventory(rows, "", true)).toEqual([
    { id: "100", name: "dns" },
    { id: "120", name: "media" },
    { id: "201", name: "resolver" },
  ]);
  expect(inventory(rows, "120,121", true)).toEqual([
    { id: "120", name: "media" },
  ]);
  expect(inventory("", "120,120 121", false)).toEqual([
    { id: "120", name: "" },
    { id: "121", name: "" },
  ]);
  expect(inventory("", "", true)).toEqual([]);
});
async function route(
  settings: Record<string, unknown>,
  body: Record<string, unknown>,
) {
  let handle: any;
  const exec = vi.fn((command: string, cb: any) => {
    const ch = Object.assign(new PassThrough(), { stderr: new PassThrough() });
    cb(null, ch);
    ch.write(
      JSON.stringify(
        command === inventoryCommand ? { rows } : { host: "demo", tables: [] },
      ),
    );
    ch.emit("close", 0);
  });
  const ctx = {
    currentActor: () => 1,
    hosts: { checkAccess: async () => ({ hasAccess: true, isOwner: true }) },
    settings: {
      onValidate: vi.fn(),
      getHost: async (_: number, k: string) => settings[k],
    },
    http: { router: () => ({ post: (_: string, fn: any) => (handle = fn) }) },
    ssh: { connect: async () => ({ client: { exec }, dispose: vi.fn() }) },
  };
  await activate(ctx as any);
  const res = { status: vi.fn().mockReturnThis(), set: vi.fn(), json: vi.fn() };
  await handle({ params: { id: "5" }, body }, res);
  return {
    exec,
    status: res.status.mock.calls[0][0],
    result: res.json.mock.calls[0][0],
  };
}
it("uses resolved settings, denies disabled hosts and ignores client claims", async () => {
  const disabled = await route({ enabled: false }, { op: "list", ct: "" });
  expect(disabled.exec).not.toHaveBeenCalled();
  const listed = await route({ enabled: true }, { op: "list", ct: "" });
  expect(listed.result.guests).toHaveLength(3);
  expect(listed.result.edit).toBe(false);
  const forged = await route(
    { enabled: true },
    { op: "read", ct: "500", guests: [{ id: "500" }] },
  );
  expect(forged.exec).toHaveBeenCalledTimes(1);
  expect(forged.exec.mock.calls[0][0]).toBe(inventoryCommand);
  expect(forged.status).not.toBe(200);
  const manual = await route(
    { enabled: true, discover: false, containers: "120" },
    { op: "list", ct: "120" },
  );
  expect(manual.exec).toHaveBeenCalledOnce();
  expect(manual.exec.mock.calls[0][0]).toContain("pct exec 120 --");
});
