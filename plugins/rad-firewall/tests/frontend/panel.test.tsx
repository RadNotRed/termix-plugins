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
async function setup(edit: boolean, locked = false) {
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
  const post = vi.fn(async (_: string, q: any) => ({
    data:
      q.op === "list"
        ? {
            host: "demo.test",
            version: "nft",
            tables: [table],
            edit,
            guests: [{ id: "120", name: "media" }],
          }
        : q.op === "read"
          ? {
              text,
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
