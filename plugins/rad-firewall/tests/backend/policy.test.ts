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
