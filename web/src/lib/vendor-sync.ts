import { createHash } from "node:crypto";
import { createGunzip } from "node:zlib";
import { Readable } from "node:stream";
import { createInterface } from "node:readline";
import { vendorSchema, type VendorFeeds } from "./cve-catalog";
import snapshot from "./host-vendor-advisories.json";

type Ranges = Record<string, [string, string][]>;
const exact = /^\d{1,6}\.\d{1,6}\.\d{1,6}$/;

export function parseCurl(rows: unknown): Ranges {
  const out: Ranges = {};
  if (!Array.isArray(rows)) return out;
  for (const row of rows) {
    if (row.withdrawn) continue;
    const ranges = row.affected.flatMap((a: { ranges: unknown[] }) => a.ranges)
      .filter((r: { type: string }) => r.type === "SEMVER");
    if (ranges.length !== 1) continue;
    const events = ranges[0].events;
    if (!events.length || events.length % 2) continue;
    const pairs: [string, string][] = [];
    for (let i = 0; i < events.length; i += 2) {
      const start = events[i].introduced, end = events[i+1].fixed;
      if (!exact.test(start) || !exact.test(end) || start === end) break;
      pairs.push([start, end]);
    }
    if (pairs.length * 2 !== events.length) continue;
    for (const id of row.aliases) if (/^CVE-\d{4}-\d{4,10}$/.test(id)) {
      if (out[id]) throw new Error("duplicate curl advisory");
      out[id] = pairs;
    }
  }
  return out;
}

export function parseTomcat(html: string): Ranges {
  const out: Ranges = {};
  const mentions = new Map<string, number>();
  for (const [, id] of html.matchAll(/>(CVE-\d{4}-\d+)<\/a>/g)) {
    mentions.set(id, (mentions.get(id) ?? 0) + 1);
  }
  for (const part of html.split("<p><strong>").slice(1)) {
    const ids = [...part.split("</p>", 1)[0].matchAll(/>(CVE-\d{4}-\d+)<\/a>/g)];
    const affected = [...part.matchAll(/<p>Affects: ([^<]+)<\/p>/g)];
    for (const [, id] of ids) {
      const match = affected[0]?.[1].match(/^9\.0\.(\d+)(?:\.M\d+)?(?: to 9\.0\.(\d+))?$/);
      if (mentions.get(id) === 1 && ids.length === 1 && affected.length === 1 && match && Number(match[2] ?? match[1]) > 0) {
        out[id] = [[`9.0.${match[1]}`, `9.0.${Number(match[2] ?? match[1]) + 1}`]];
      }
    }
  }
  return out;
}

// Stream other.xml so a full repository is never retained as uncompressed text.
export async function readKylin(data: Buffer, checksum: string) {
  if (createHash("sha256").update(data).digest("hex") !== checksum) throw new Error("checksum");
  const xml = Readable.from([data]).pipe(createGunzip());
  let bytes = 0;
  xml.on("data", chunk => {
    bytes += chunk.length;
    if (bytes > 256 << 20) xml.destroy(new Error("oversize"));
  });
  const fixes: Record<string, string[]> = {};
  let name = "", key = "", closed = false;
  const ids = new Set<string>();
  try {
    for await (const line of createInterface({ input: xml })) {
      if (line.length > 1_000_000) throw new Error("invalid metadata");
      if (line.startsWith("<package ")) {
        name = line.match(/ name="(openssh-server|openssl|glibc|sudo|curl|polkit|systemd|tomcat|nginx|haproxy|redis)" arch="(?:x86_64|noarch)"/)?.[1] ?? "";
        key = "";
        ids.clear();
      } else if (line.startsWith("</package>")) {
        if (key && ids.size) fixes[key] = [...ids];
        name = key = "";
      } else if (name && line.includes("<version ")) {
        const v = line.match(/ ver="([a-z0-9.]+)" rel="([a-z0-9._]+\.ky10)"/);
        if (v) key = (name === "openssh-server" ? "openssh" : name) + "@" + v[1] + "-" + v[2];
      } else if (key && !/revert|regression|incomplete|partial/i.test(line)) {
        const list = line.replace(/^\s*<changelog(?: [^>]*)?>/, "").match(/^\s*-\s*(?:DESC:\s*)?fix(?:es|ed)?[ :]+(CVE-\d{4}-\d{4,10}(?:[, ]+CVE-\d{4}-\d{4,10})*)\b/i);
        if (list) for (const id of list[1].toUpperCase().split(/[, ]+/)) ids.add(id);
      } else if (line.trim() === "</otherdata>") closed = true;
    }
  } finally {
    xml.destroy();
  }
  if (!closed || !Object.keys(fixes).length) throw new Error("incomplete metadata");
  return fixes;
}

async function download(url: string, limit: number, fetcher: typeof fetch) {
  const res = await fetcher(url, { redirect: "error", cache: "no-store", signal: AbortSignal.timeout(60000) });
  if (!res.ok || !res.body) throw new Error("unavailable");
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) return Buffer.concat(chunks);
    size += value.length;
    if (size > limit) {
      await reader.cancel();
      throw new Error("oversize");
    }
    chunks.push(value);
  }
}

export async function refreshVendors(previous: VendorFeeds = {}, fetcher = fetch) {
  const feeds = { ...previous };
  const warnings: string[] = [];
  const checkedAt = new Date().toISOString();
  const sources = snapshot.sources;
  for (const source of ["tomcat", "curl", "kylin"] as const) {
    try {
      const raw = (await download(sources[source], 4 << 20, fetcher)).toString();
      if (source === "kylin") {
        const meta = raw.match(/<data type="other">([\s\S]*?)<\/data>/)?.[1] ?? "";
        const checksum = meta.match(/<checksum type="sha256">([a-f0-9]{64})<\/checksum>/)?.[1];
        if (!checksum || !meta.includes(`href="repodata/${checksum}-other.xml.gz"`)) throw new Error("metadata");
        const fixes = previous.kylin?.checksum === checksum ? previous.kylin.fixes :
          await readKylin(await download(new URL(checksum+"-other.xml.gz", sources.kylin).href, 64 << 20, fetcher), checksum);
        feeds.kylin = vendorSchema.parse({ kylin: { checkedAt, checksum, fixes } }).kylin;
      } else {
        const ranges = source === "tomcat" ? parseTomcat(raw) : parseCurl(JSON.parse(raw));
        // Reject truncated or reformatted pages rather than replacing a good feed.
        if (Object.keys(ranges).length < Object.keys(snapshot[source]).length * 0.8) throw new Error("incomplete");
        feeds[source] = vendorSchema.parse({ [source]: { checkedAt, ranges } })[source];
      }
    } catch {
      warnings.push(`${source} 官网未能更新，沿用已有数据`);
    }
  }
  return { feeds, updated: 3 - warnings.length, warnings };
}
