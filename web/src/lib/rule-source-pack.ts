import { createHash } from "node:crypto";
import { lookup } from "node:dns";
import { get } from "node:https";
import { BlockList, isIP } from "node:net";
import { z } from "zod";
import { thresholdSchema } from "./runtime-rules";

export const maxBytes = 256 * 1024;
export const ruleSchema = z.object({
  code: z.string().regex(/^[A-Z][A-Z0-9_]{0,31}$/),
  name: z.string().trim().min(1).max(100),
  description: z.string().trim().min(1).max(500),
  severity: z.enum(["low", "medium", "high", "critical"]),
  remediation: z.string().trim().min(1).max(500),
  match: thresholdSchema,
}).strict();
export type SourceRule = z.infer<typeof ruleSchema>;
const schema = z.object({
  format: z.literal("ocula.rules.v1"),
  version: z.number().int().min(1).max(2147483647),
  rules: z.array(ruleSchema).min(1).max(200),
}).strict();

export const examplePack: z.infer<typeof schema> = {
  format: "ocula.rules.v1", version: 1,
  rules: [{
    code: "PHONE_BATCH", name: "单次响应含较多手机号", severity: "medium",
    description: "单次响应中手机号累计命中至少 10 次，包含重复值。",
    remediation: "核实业务用途、访问权限及脱敏要求。",
    match: { direction: "response_body", dataType: "cn_phone", minCount: 10 },
  }],
};

export class SourceError extends Error {}

export function parsePack(text: string) {
  if (Buffer.byteLength(text) > maxBytes) throw new SourceError("规则包超过 256 KB");
  let input: unknown;
  try { input = JSON.parse(text); } catch { throw new SourceError("文件不是有效的 JSON"); }
  const parsed = schema.safeParse(input);
  if (!parsed.success) {
    const path = parsed.error.issues[0].path.join(".") || "根节点";
    throw new SourceError("规则包格式错误，请检查 " + path + " 并对照示例");
  }
  const { rules } = parsed.data;
  if (new Set(rules.map(r => r.code)).size !== rules.length) throw new SourceError("包内规则编号重复");
  rules.sort((a,b) => a.code.localeCompare(b.code));
  const digest = createHash("sha256").update(JSON.stringify(parsed.data)).digest("hex");
  return { ...parsed.data, digest, bytes: Buffer.byteLength(text) };
}

export function planChanges(previous: SourceRule[], next: SourceRule[]) {
  const remaining = new Map(previous.map(r => [r.code, r]));
  const added: SourceRule[] = [], updated: SourceRule[] = [];
  for (const rule of next) {
    const old = remaining.get(rule.code);
    if (!old) added.push(rule);
    else if (JSON.stringify(old) !== JSON.stringify(rule)) updated.push(rule);
    remaining.delete(rule.code);
  }
  return { added, updated, removed: [...remaining.keys()] };
}

export function sourceUrl(value: string) {
  const message = "请使用不含账号、参数和片段的公网 HTTPS 域名地址（443 端口）";
  let url: URL;
  try { url = new URL(value); } catch { throw new SourceError(message); }
  if (url.protocol !== "https:" || url.port || url.username || url.password || url.search || url.hash ||
      isIP(url.hostname) || !/\.[a-z]{2,}$/.test(url.hostname) || /\.(local|internal|localhost)$/.test(url.hostname)) {
    throw new SourceError(message);
  }
  return url.href;
}

const reserved = new BlockList();
for (const [ip,bits] of [
  ["0.0.0.0",8], ["10.0.0.0",8], ["100.64.0.0",10], ["127.0.0.0",8], ["169.254.0.0",16],
  ["172.16.0.0",12], ["192.0.0.0",24], ["192.0.2.0",24], ["192.88.99.0",24], ["192.168.0.0",16],
  ["198.18.0.0",15], ["198.51.100.0",24], ["203.0.113.0",24], ["224.0.0.0",3],
] as const) reserved.addSubnet(ip,bits);
export const publicAddress = (ip: string) => isIP(ip) === 4 && !reserved.check(ip);

// Validate the address in the socket lookup itself. No redirects, proxy, cookies or compressed responses.
export function downloadPack(url: string, etag?: string | null) {
  const target = sourceUrl(url);
  return new Promise<{text: string; etag: string | null} | null>((resolve, reject) => {
    const req = get(target, {
      agent: false, family: 4, signal: AbortSignal.timeout(10000),
      headers: { Accept: "application/json", ...(etag ? { "If-None-Match": etag } : {}) },
      lookup(host, _options, done) {
        lookup(host, {family:4}, (error, address) => {
          if (error || !publicAddress(address)) return done(new Error("invalid address"), "", 4);
          done(null, address, 4);
        });
      },
    }, res => {
      if (res.statusCode === 304 && etag) { res.destroy(); resolve(null); return; }
      if (res.statusCode !== 200 || res.headers["content-encoding"]) {
        res.destroy();
        reject(new SourceError("规则源需直接返回未压缩的 JSON，收到 HTTP " + res.statusCode));
        return;
      }
      const chunks: Buffer[] = [];
      let size = 0;
      res.on("error", () => reject(new SourceError("下载中断，保留上次规则")));
      res.on("data", (chunk: Buffer) => {
        size += chunk.length;
        if (size > maxBytes) { reject(new SourceError("规则包超过 256 KB")); res.destroy(); return; }
        chunks.push(chunk);
      });
      res.on("end", () => {
        const tag = res.headers.etag;
        resolve({text: Buffer.concat(chunks).toString("utf8"), etag: tag && /^[ -~]{1,256}$/.test(tag) ? tag : null});
      });
    });
    req.on("error", () => reject(new SourceError("无法下载规则包，请检查公网 IPv4、证书和连接超时")));
  });
}
