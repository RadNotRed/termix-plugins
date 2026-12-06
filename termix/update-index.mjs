import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { basename } from "node:path";

const [indexPath, manifestPath, artifactPath, publishedAt] = process.argv.slice(2);
const { GITHUB_SERVER_URL: server, GITHUB_REPOSITORY: repository, TERMIX_PLUGIN_PUBLIC_KEY: key } = process.env;
const readJson = path => JSON.parse(readFileSync(path, "utf8"));

const index = readJson(indexPath);
const manifest = readJson(manifestPath);
const publicKey = key?.trim();
if (!/^[A-Za-z0-9+/]{43}=$/.test(publicKey ?? "")) throw new Error("Set TERMIX_PLUGIN_PUBLIC_KEY to the public key printed by termix-plugin keygen.");
if (index.publicKey && index.publicKey !== publicKey) throw new Error("The public key differs from the key already pinned by Termix.");
if (!publishedAt || !Number.isFinite(Date.parse(publishedAt))) throw new Error("Provide the GitHub release publication time.");
if (basename(artifactPath) !== `${manifest.id}-${manifest.version}.tmxplug`) throw new Error("The package filename must match the manifest.");

const artifact = readFileSync(artifactPath);
const signature = readFileSync(`${artifactPath}.sig`, "utf8").trim();
if (Buffer.from(signature, "base64").length !== 64) throw new Error("The package is missing a valid Ed25519 signature.");
const repositoryUrl = new URL(repository, `${server}/`).href;
const tag = `${manifest.id}-v${manifest.version}`;
const release = {
  version: manifest.version,
  api: /^\^(\d+)\./.exec(manifest.engine.api)[1],
  engine: manifest.engine,
  url: `${repositoryUrl}/releases/download/${tag}/${basename(artifactPath)}`,
  sha256: createHash("sha256").update(artifact).digest("hex"),
  signature,
  size: artifact.length,
  capabilities: manifest.capabilities,
  releaseNotesUrl: `${repositoryUrl}/releases/tag/${tag}`,
  publishedAt,
};

const existing = index.plugins.find(plugin => plugin.id === manifest.id);
const oldRelease = existing?.versions.find(version => version.version === release.version);
if (oldRelease && oldRelease.sha256 !== release.sha256) throw new Error("A different package already uses this version.");
const versions = [release, ...(existing?.versions ?? []).filter(version => version.version !== release.version)];
versions.sort((a, b) => b.version.localeCompare(a.version, "en", { numeric: true }));
const metadata = {
  id: manifest.id,
  name: manifest.name,
  description: manifest.description,
  author: manifest.author.name,
  category: manifest.category,
  repository: repositoryUrl,
  icon: manifest.icon,
  features: manifest.features,
};
const plugin = { ...(versions[0] === release ? metadata : existing), versions };
const plugins = existing ? index.plugins.map(item => item === existing ? plugin : item) : [...index.plugins, plugin];
const updatedAt = new Date(Math.max(Date.parse(index.updatedAt), Date.parse(publishedAt))).toISOString();
writeFileSync(indexPath, JSON.stringify({ ...index, publicKey, updatedAt, plugins }, null, 2) + "\n");
