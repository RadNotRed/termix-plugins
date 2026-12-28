import { cleanup, fireEvent, screen, waitFor } from "@testing-library/react";
import { it, expect, afterEach, vi } from "vitest";
import { renderWithApp } from "@termix-ssh/plugin-sdk/testing";
import { activate } from "../../src/frontend/index";
import manifest from "../../manifest.json";
let app: Awaited<ReturnType<typeof renderWithApp>>;
afterEach(async () => {
  cleanup();
  await app?.deactivate();
});
async function setup(edit: boolean, locked = false, batch = false) {
  const host = {
    id: 1,
    syncId: "fw-demo",
    ip: "192.0.2.1",
    name: "Example",
    pluginSettings: { "rad-firewall": { enabled: true, edit } },
  };
  const table = { family: "inet", name: locked ? "filter" : "demo", locked };
  const text =
    "table inet " +
    table.name +
    " {\n chain guard {\n  tcp dport 22 accept\n  counter drop\n }\n}\n";
  const base = {
    text,
    revision: "rev",
    live: text,
    backups: [],
    path: "/etc/demo.nft",
  };
  let generation = 0;
  const post = vi.fn(async (_: string, q: any) => ({
    data:
      q.op === "list"
        ? {
            host: "demo.test",
            version: "nft",
            tables: batch
              ? [
                  table,
                  { family: "ip", name: "demo", locked: false },
                  { family: "inet", name: "large", locked: false },
                ]
              : [table],
            snapshots: batch
              ? {
                  "inet demo": base,
                  "ip demo": {
                    ...base,
                    text: text.replace("22", String(8000 + ++generation)),
                  },
                }
              : undefined,
            edit,
            guests: [{ id: "120", name: "media" }],
          }
        : q.op === "read"
          ? {
              text: q.name === "large" ? text.replace("22", "8888") : text,
              revision: "rev",
              live: text,
              backups: [],
              path: "/etc/demo.nft",
            }
          : { ok: true, id: "trial", seconds: 90 },
  }));
  app = await renderWithApp(
    { activate },
    {
      pluginId: "rad-firewall",
      manifest: manifest as never,
      hosts: [host],
      api: { post } as any,
    },
  );
  app.renderTab("rad-firewall", { host: host as any });
  await screen.findByText("tcp dport 22 accept");
  return post;
}
it("stages removals, validates before trial and explicitly rolls back", async () => {
  const post = await setup(true);
  fireEvent.click(screen.getAllByTitle("Remove from draft")[0]);
  expect(post).toHaveBeenCalledTimes(2);
  fireEvent.click(screen.getByText("Review changes"));
  fireEvent.click(await screen.findByText("Start 90-second trial"));
  fireEvent.click(await screen.findByText("Roll back now"));
  await waitFor(() =>
    expect(post.mock.calls.map((x) => x[1].op)).toEqual([
      "list",
      "read",
      "validate",
      "apply",
      "undo",
      "list",
      "read",
    ]),
  );
});
it("builds a counted port rule", async () => {
  await setup(true);
  fireEvent.click(screen.getByText("Add rule"));
  fireEvent.change(screen.getByPlaceholderText("22, 80, 8000-8100"), {
    target: { value: "80,443" },
  });
  fireEvent.click(screen.getByText("Stage rule"));
  expect(screen.getByText("tcp dport { 80, 443 } counter accept")).toBeTruthy();
});
it.each([
  [false, false],
  [true, true],
])("locks protected or read only tables", async (edit, locked) => {
  await setup(edit, locked);
  expect(screen.queryByText("Add rule")).toBeNull();
  fireEvent.click(screen.getByText("Editor"));
  expect(
    (screen.getByLabelText("Native nftables policy") as HTMLTextAreaElement)
      .readOnly,
  ).toBe(true);
});
it("uses the discovered inventory and a native startup switch", async () => {
  const post = await setup(true);
  expect(screen.getByText("Target")).toBeTruthy();
  fireEvent.click(screen.getAllByTitle("Remove from draft")[0]);
  const toggle = screen.getByRole("switch");
  fireEvent.click(toggle);
  fireEvent.click(screen.getByText("Review changes"));
  await waitFor(() =>
    expect(post.mock.calls.at(-1)?.[1]).toMatchObject({
      op: "validate",
      persist: true,
    }),
  );
});
it("switches across families with no SSH request, caches misses, and resamples on Refresh", async () => {
  const post = await setup(true, false, true);
  const pick = (name: string) =>
    fireEvent.click(screen.getByRole("button", { name }));
  expect(post).toHaveBeenCalledTimes(1);
  pick("ip demo");
  expect(screen.getByText("tcp dport 8001 accept")).toBeTruthy();
  pick("inet demo");
  expect(screen.getByText("tcp dport 22 accept")).toBeTruthy();
  expect(post).toHaveBeenCalledTimes(1);
  pick("inet large");
  await screen.findByText("tcp dport 8888 accept");
  pick("ip demo");
  pick("inet large");
  pick("ip demo");
  expect(post).toHaveBeenCalledTimes(2);
  pick("Refresh");
  await screen.findByText("tcp dport 8002 accept");
  pick("inet large");
  await screen.findByText("tcp dport 8888 accept");
  expect(post.mock.calls.map((x) => x[1].op)).toEqual([
    "list",
    "read",
    "list",
    "read",
  ]);
});
it("discards on-demand snapshots when a host tab unmounts", async () => {
  const first = await setup(true, false, true);
  fireEvent.click(screen.getByText("large"));
  await screen.findByText("tcp dport 8888 accept");
  cleanup();
  await app.deactivate();
  const second = await setup(true, false, true);
  fireEvent.click(screen.getByText("large"));
  await screen.findByText("tcp dport 8888 accept");
  for (const post of [first, second])
    expect(post.mock.calls.map((c) => c[1].op)).toEqual(["list", "read"]);
});
