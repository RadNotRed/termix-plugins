// Run only on the SSH node. A guest never supplies the allowlist for another guest.
export const inventoryCommand = `if [ ! -x /usr/sbin/pct ] || [ ! -d /etc/pve ]; then printf '{"rows":""}'; exit 0; fi
set -- /usr/bin/python3 -I -c 'import json,subprocess
r=subprocess.run(["/usr/sbin/pct","list"],capture_output=True,text=True,timeout=12,check=True)
print(json.dumps(dict(rows=r.stdout)))'
if [ "$(id -u)" = 0 ]; then exec "$@"; else exec sudo -n "$@"; fi`;

export type Guest = { id: string; name: string };
export function inventory(
  rows: string,
  manual: string,
  discover: boolean,
): Guest[] {
  const ids = new Set(manual.split(/[,\s]+/).filter(Boolean));
  if (!discover) return [...ids].map((id) => ({ id, name: "" }));
  const found = new Map<string, Guest>();
  for (const line of rows.split("\n")) {
    const [id, state, ...rest] = line.trim().split(/\s+/);
    if (
      !/^[1-9]\d{2,8}$/.test(id) ||
      state !== "running" ||
      (ids.size && !ids.has(id))
    )
      continue;
    found.set(id, { id, name: rest.at(-1)?.slice(0, 128) || "" });
  }
  return [...found.values()].sort((a, b) => Number(a.id) - Number(b.id));
}
