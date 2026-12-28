import type { PluginContext } from "@termix-ssh/plugin-sdk/backend";
import type { Router } from "express";
import type { Readable } from "node:stream";
import { inventory, inventoryCommand } from "./inventory.js";
import { agent } from "./agent.js";
interface SSH {
  exec(
    cmd: string,
    cb: (err: Error | undefined, ch: Readable & { stderr: Readable }) => void,
  ): void;
}
const readOps = ["list", "read", "export", "backup"];
const operations = [...readOps, "validate", "apply", "undo", "keep"];
export function command(
  input: Record<string, unknown>,
  allowed: string,
  edit: boolean,
) {
  if (!input || !operations.includes(input.op as string))
    throw Error("Unsupported request");
  if (!edit && !readOps.includes(input.op as string))
    throw Error("Enable edits in this host’s Rad Firewall settings.");
  const ct = input.ct;
  if (
    ct !== "" &&
    (typeof ct !== "string" ||
      !/^\d{3,9}$/.test(ct) ||
      !allowed.split(/[,\s]+/).includes(ct))
  )
    throw Error("Container is not enabled for this host.");
  const data = Buffer.from(JSON.stringify(input));
  if (data.length > 74000) throw Error("Request too large.");
  const script = Buffer.from(agent).toString("base64");
  const run =
    (ct ? "pct exec " + ct + " -- " : "") +
    `/usr/bin/python3 -I -c "import base64;exec(base64.b64decode('${script}'))" ${data.toString("base64")}`;
  return (
    "set -- " +
    run +
    '; if [ "$(id -u)" = 0 ]; then exec "$@"; else exec sudo -n "$@"; fi'
  );
}
export async function execute(ctx: PluginContext, host: number, cmd: string) {
  const { client, dispose } = await ctx.ssh.connect<SSH>(host, {
    purpose: "rad-firewall",
  });
  let timer: ReturnType<typeof setTimeout>;
  try {
    return await new Promise<Record<string, unknown>>((resolve, reject) => {
      timer = setTimeout(
        () =>
          reject(Error("SSH timed out. Any unconfirmed trial will roll back.")),
        35000,
      );
      client.exec(cmd, (err, ch) => {
        if (err) return reject(err);
        const out: Buffer[] = [];
        let size = 0,
          stderr = "";
        ch.on("data", (chunk) => {
          size += chunk.length;
          if (size > 4 * 1024 * 1024)
            reject(Error("Output exceeds 4 MiB. Select a single table."));
          else out.push(Buffer.from(chunk));
        });
        ch.stderr.on("data", (chunk) => {
          if (stderr.length < 500) stderr += String(chunk).slice(0, 500);
        });
        ch.on("error", reject);
        ch.stderr.on("error", reject);
        ch.on("close", (code) => {
          if (code !== 0)
            return reject(
              Error(
                stderr.startsWith("sudo:")
                  ? "SSH needs root or noninteractive sudo."
                  : "Remote execution failed. Check Python 3, nft, SSH permissions and CT status.",
              ),
            );
          try {
            resolve(JSON.parse(Buffer.concat(out).toString()));
          } catch {
            reject(Error("Invalid remote response."));
          }
        });
      });
    });
  } finally {
    clearTimeout(timer);
    await dispose();
  }
}
export async function activate(ctx: PluginContext) {
  ctx.settings.onValidate("host", (s) => {
    const e: Record<string, string> = {};
    if (
      s.containers &&
      !/^\s*\d{3,9}(?:[\s,]+\d{3,9})*\s*$/.test(String(s.containers))
    )
      e.containers = "Enter comma-separated numeric CT IDs.";
    return e;
  });
  ctx.http.router<Router>().post("/hosts/:id", async (req, res) => {
    res.set("Cache-Control", "no-store");
    try {
      const id = Number(req.params.id);
      if (!ctx.currentActor() || !Number.isSafeInteger(id) || id < 1) {
        res.status(403).json({ error: "Sign in and select a host." });
        return;
      }
      const access = await ctx.hosts.checkAccess(id, "manage");
      if (
        !access.hasAccess ||
        !access.isOwner ||
        (await ctx.settings.getHost(id, "enabled")) !== true
      ) {
        res.status(403).json({
          error:
            "Only the host owner can use an enabled Rad Firewall connection.",
        });
        return;
      }
      const allowed =
        (await ctx.settings.getHost<string>(id, "containers")) || "";
      const edit = (await ctx.settings.getHost(id, "edit")) === true;
      const discover = (await ctx.settings.getHost(id, "discover")) !== false;
      const needInventory = req.body?.op === "list" || !!req.body?.ct;
      let rows = "",
        discoveryError = "";
      if (discover && needInventory) {
        try {
          const data = await execute(ctx, id, inventoryCommand);
          if (typeof data.rows !== "string") throw Error("Invalid CT list");
          rows = data.rows;
        } catch {
          discoveryError =
            "Could not list Proxmox containers. Check pct permissions on the SSH host or turn off discovery and set CT IDs manually.";
          if (req.body?.ct) throw Error(discoveryError);
        }
      }
      const guests = inventory(rows, allowed, discover);
      const result = await execute(
        ctx,
        id,
        command(req.body, guests.map((g) => g.id).join(","), edit),
      );
      res
        .status(result.error ? 409 : 200)
        .json({
          ...result,
          edit,
          ...(req.body.op === "list" ? { guests, discoveryError } : {}),
        });
    } catch (err) {
      res.status(502).json({
        error:
          err instanceof Error
            ? err.message.slice(0, 400)
            : "SSH request failed",
      });
    }
  });
}
