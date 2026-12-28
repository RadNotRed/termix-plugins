export type Table = { family: string; name: string; locked: boolean };
export type Snapshot = {
  text: string;
  live: string;
  revision: string;
  path: string;
  backups: string[];
};
export const key = (t: Table) => t.family + " " + t.name;
export const template = (t: Table) => `table ${key(t)} {
  chain input {
    type filter hook input priority 0; policy accept;
  }
}
`;
export type Rule = { line: number; chain: string; text: string };
export function parse(text: string) {
  let chain = "";
  const rules: Rule[] = [],
    chains: Record<string, number> = Object.create(null);
  text.split("\n").forEach((raw, line) => {
    const row = raw.trim().replace(/\s+# handle \d+$/, "");
    const match = row.match(/^chain\s+([\w.-]+)\s*\{$/);
    if (match) {
      chain = match[1];
      return;
    }
    if (!chain) return;
    if (row === "}") {
      chains[chain] = line;
      chain = "";
      return;
    }
    if (!row || /^(type |policy |flags |comment |#)/.test(row)) return;
    rules.push({ line, chain, text: row });
  });
  return { rules, chains };
}
export function change(text: string, line: number, value: string, remove = 0) {
  const lines = text.split("\n");
  lines.splice(line, remove, ...(value ? ["\t\t" + value.trim()] : []));
  return lines.join("\n");
}
export function diff(before: string, after: string) {
  const a = before.split("\n"),
    b = after.split("\n");
  let i = 0;
  while (i < a.length && a[i] === b[i]) i++;
  let j = a.length,
    k = b.length;
  while (j > i && k > i && a[j - 1] === b[k - 1]) {
    j--;
    k--;
  }
  return [
    ...a.slice(Math.max(0, i - 2), i).map((v) => "  " + v),
    ...a.slice(i, j).map((v) => "- " + v),
    ...b.slice(i, k).map((v) => "+ " + v),
    ...b.slice(k, k + 2).map((v) => "  " + v),
  ];
}
export function unpack(input: string, t: Table) {
  const s = input.replace(/\r\n/g, "\n").trim();
  // nft emits top-level closing braces at column zero. Never import the other
  // tables, a global flush, or a script preamble from a ruleset export.
  const parts = s.split(/^(?=table [\w]+ [\w.-]+ \{)/m);
  const matches = parts.filter((p) => p.startsWith("table " + key(t) + " {"));
  if (matches.length !== 1)
    throw Error("Expected one table " + key(t) + " { … } block in this file.");
  const body = matches[0].split(/^\}\s*$/m);
  if (body.length === 1) return matches[0].trim() + "\n";
  return body[0] + "}\n";
}
