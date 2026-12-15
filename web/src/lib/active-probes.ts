import crypto from "crypto";
import { execFile } from "child_process";
import fs from "fs/promises";
import { constants as fsConstants } from "fs";
import tls from "tls";
import { promisify } from "util";
import { inspectBodyText, sanitizeText } from "./detector";
import type { EphemeralRawPayload } from "./ephemeral-vault";

const execFileAsync = promisify(execFile);

export type ScanProfile =
  | "exposures"
  | "headers_cors"
  | "tls"
  | "api_reverify"
  | "nuclei_cve";

export const ALL_SCAN_PROFILES: ScanProfile[] = [
  "exposures",
  "headers_cors",
  "tls",
  "api_reverify",
  "nuclei_cve",
];

export interface ProbeFinding {
  ruleCode: string;
  severity: "critical" | "high" | "medium" | "low";
  title: string;
  summary: string;
  path: string;
  method: string;
  statusCode?: number;
  evidenceSnippet: string;
  evidenceDetails: Record<string, unknown>;
  endpointId?: string;
  upgradePassiveSource?: boolean;
  rawSnapshot?: EphemeralRawPayload;
}

export interface ProbeStats {
  requestsSent: number;
}

export interface CatchAllBaseline {
  statusCode: number;
  contentLength: number;
  headHash: string;
}

export interface ApiReverifyCandidate {
  id: string;
  method: string;
  pathTemplate: string;
  samplePath?: string | null;
}

const REQUEST_TIMEOUT_MS = 5_000;
const MIN_REQUEST_INTERVAL_MS = 200; // <= 5 QPS
const MAX_BODY_BYTES = 131_072;
const RAW_SNAPSHOT_MAX_CHARS = 131_072;
const CORS_PROBE_ORIGIN = "https://ocula-cors-probe.invalid";
const USER_AGENT = "Ocula-ActiveAudit/1.2 (Authorized-Self-Check; Read-Only)";

let nextAllowedRequestAt = 0;

async function paceRequest(signal?: AbortSignal): Promise<void> {
  if (signal?.aborted) throw new Error("Scan aborted");
  const now = Date.now();
  const waitMs = Math.max(0, nextAllowedRequestAt - now);
  nextAllowedRequestAt = Math.max(now, nextAllowedRequestAt) + MIN_REQUEST_INTERVAL_MS;
  if (waitMs === 0) return;

  await new Promise<void>((resolve, reject) => {
    const timer = setTimeout(() => {
      signal?.removeEventListener("abort", onAbort);
      resolve();
    }, waitMs);
    const onAbort = () => {
      clearTimeout(timer);
      reject(new Error("Scan aborted"));
    };
    signal?.addEventListener("abort", onAbort, { once: true });
  });
}

export function maskActiveEvidence(raw: string): string {
  if (!raw) return "";
  let out = sanitizeText(raw);
  // Mask URI credentials: scheme://user:pass@host
  out = out.replace(
    /([a-z][a-z0-9+.-]*:\/\/)([^:@\s/]+):([^@\s/]+)@/gi,
    "$1$2:[REDACTED]@"
  );
  // Mask KEY=value secrets (.env / config / properties)
  out = out.replace(
    /\b([A-Z0-9_.-]*(?:PASSWORD|PASSWD|PWD|SECRET|TOKEN|API_?KEY|ACCESS_?KEY|PRIVATE_?KEY|DATABASE_URL|REDIS_URL|MONGO_URL|DSN|CREDENTIAL|AUTH|SIGNING|SALT)[A-Z0-9_.-]*)\s*=\s*(?:"[^"\r\n]*"|'[^'\r\n]*'|[^\s"'`&#;,\r\n]+)/gi,
    "$1=[REDACTED]"
  );
  out = out.replace(/\0/g, "").replace(/\r?\n+/g, " ").trim();
  return out.length > 500 ? `${out.slice(0, 497)}...` : out;
}

interface SafeHttpResult {
  status: number;
  headers: Headers;
  body: string;
  byteLength: number;
  requestHeaders: Record<string, string>;
  targetUrl: string;
}

function headersToRecord(headers: Headers): Record<string, string> {
  const out: Record<string, string> = {};
  headers.forEach((value, key) => {
    out[key] = value.slice(0, RAW_SNAPSHOT_MAX_CHARS);
  });
  return out;
}

function buildHttpRawSnapshot(params: {
  method: string;
  targetUrl: string;
  requestHeaders: Record<string, string>;
  requestBody?: string;
  responseStatus: number;
  responseHeaders: Headers;
  responseBody: string;
}): EphemeralRawPayload {
  let queryString = "";
  let pathWithQuery = params.targetUrl;
  try {
    const parsed = new URL(params.targetUrl);
    queryString = parsed.search ? parsed.search.slice(1) : "";
    pathWithQuery = `${parsed.pathname}${parsed.search}`;
  } catch {
    // Keep targetUrl as-is when not a full URL
  }

  const requestLine = `${params.method} ${pathWithQuery} HTTP/1.1`.slice(0, 8192);
  const requestBody = (params.requestBody ?? "").slice(0, RAW_SNAPSHOT_MAX_CHARS);
  const responseHeaders = headersToRecord(params.responseHeaders);
  const responseBody = params.responseBody.slice(0, RAW_SNAPSHOT_MAX_CHARS);

  const reqHeaderLines = Object.entries(params.requestHeaders)
    .map(([k, v]) => `${k}: ${v}`)
    .join("\n");
  const respHeaderLines = Object.entries(responseHeaders)
    .map(([k, v]) => `${k}: ${v}`)
    .join("\n");

  const requestSnippet = [
    requestLine,
    reqHeaderLines,
    requestBody ? `\n${requestBody}` : "",
  ]
    .filter(Boolean)
    .join("\n")
    .slice(0, RAW_SNAPSHOT_MAX_CHARS);

  const responseSnippet = [
    `HTTP/1.1 ${params.responseStatus}`,
    respHeaderLines,
    responseBody ? `\n${responseBody}` : "",
  ]
    .filter(Boolean)
    .join("\n")
    .slice(0, RAW_SNAPSHOT_MAX_CHARS);

  return {
    requestLine,
    requestHeaders: params.requestHeaders,
    queryString: queryString.slice(0, RAW_SNAPSHOT_MAX_CHARS),
    requestBody,
    responseStatus: params.responseStatus,
    responseHeaders,
    responseBody,
    requestSnippet,
    responseSnippet,
  };
}

/**
 * Attach rawSnapshot as a non-enumerable property so it is accessible via
 * `finding.rawSnapshot` for encrypted EvidenceVault storage while preventing
 * accidental plaintext leakage into JSON.stringify(finding) or ScanJob.summaryJson.
 */
function attachRawSnapshot(
  finding: ProbeFinding,
  rawSnapshot: EphemeralRawPayload
): ProbeFinding {
  Object.defineProperty(finding, "rawSnapshot", {
    value: rawSnapshot,
    enumerable: false,
    writable: true,
    configurable: true,
  });
  return finding;
}

async function safeReadOnlyFetch(
  targetUrl: string,
  method: "GET" | "HEAD" | "OPTIONS",
  options: {
    headers?: Record<string, string>;
    redirect?: RequestRedirect;
    signal?: AbortSignal;
    stats?: ProbeStats;
  } = {}
): Promise<SafeHttpResult | null> {
  await paceRequest(options.signal);
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);
  const onParentAbort = () => controller.abort();
  options.signal?.addEventListener("abort", onParentAbort, { once: true });

  const requestHeaders: Record<string, string> = {
    "User-Agent": USER_AGENT,
    Accept: "*/*",
    ...(options.headers ?? {}),
  };

  try {
    if (options.stats) options.stats.requestsSent += 1;
    const res = await fetch(targetUrl, {
      method,
      redirect: options.redirect ?? "manual",
      signal: controller.signal,
      headers: requestHeaders,
    });
    const rawBuf = method === "HEAD" ? new ArrayBuffer(0) : await res.arrayBuffer();
    const slice = Buffer.from(rawBuf).subarray(0, MAX_BODY_BYTES);
    return {
      status: res.status,
      headers: res.headers,
      body: slice.toString("utf8"),
      byteLength: rawBuf.byteLength,
      requestHeaders,
      targetUrl,
    };
  } catch (err) {
    if (options.signal?.aborted) throw err;
    return null;
  } finally {
    clearTimeout(timer);
    options.signal?.removeEventListener("abort", onParentAbort);
  }
}

function sha256Head(body: string): string {
  return crypto
    .createHash("sha256")
    .update(Buffer.from(body, "utf8").subarray(0, 256))
    .digest("hex");
}

function joinUrl(baseUrl: string, path: string): string {
  const normalizedBase = baseUrl.replace(/\/+$/, "");
  const normalizedPath = path.startsWith("/") ? path : `/${path}`;
  return `${normalizedBase}${normalizedPath}`;
}

export async function probeCatchAllBaseline(
  baseUrl: string,
  signal?: AbortSignal,
  stats?: ProbeStats
): Promise<CatchAllBaseline | null> {
  const rand = crypto.randomBytes(6).toString("hex");
  const res = await safeReadOnlyFetch(
    joinUrl(baseUrl, `/__ocula_probe_404_${rand}`),
    "GET",
    { signal, stats, redirect: "manual" }
  );
  if (!res) return null;
  return {
    statusCode: res.status,
    contentLength: res.byteLength,
    headHash: sha256Head(res.body),
  };
}

function matchesBaseline(
  baseline: CatchAllBaseline | null,
  status: number,
  body: string,
  byteLength: number
): boolean {
  if (!baseline || baseline.statusCode !== 200 || status !== 200) return false;
  if (sha256Head(body) === baseline.headHash) return true;
  return baseline.contentLength > 0 && Math.abs(byteLength - baseline.contentLength) <= 32;
}

interface ExposureProbeDef {
  path: string;
  label: string;
  severity: "critical" | "high" | "medium" | "low";
  match: (body: string, headers: Headers) => boolean;
}

const EXPOSURE_PROBES: ExposureProbeDef[] = [
  { path: "/.git/config", label: "Git 仓库配置暴露", severity: "critical", match: (b) => /\[core\]|\[remote\s+"/i.test(b) },
  { path: "/.env", label: "环境变量文件 (.env) 暴露", severity: "critical", match: (b) => /^[A-Z0-9_]{3,}\s*=/m.test(b) },
  { path: "/actuator/env", label: "Spring Actuator /env 暴露", severity: "critical", match: (b) => /activeProfiles|propertySources/i.test(b) },
  { path: "/actuator/heapdump", label: "Spring Actuator Heapdump 暴露", severity: "critical", match: (b, h) => /JAVA PROFILE/i.test(b) || /octet-stream/i.test(h.get("content-type") ?? "") },
  { path: "/actuator/health", label: "Spring Actuator /health 暴露", severity: "medium", match: (b) => /"status"\s*:\s*"(UP|DOWN|OUT_OF_SERVICE)"/i.test(b) },
  { path: "/swagger-ui.html", label: "Swagger UI 文档暴露", severity: "medium", match: (b) => /swagger-ui|SwaggerUIBundle/i.test(b) },
  { path: "/swagger-ui/index.html", label: "Swagger UI 文档暴露", severity: "medium", match: (b) => /swagger-ui|SwaggerUIBundle/i.test(b) },
  { path: "/v3/api-docs", label: "OpenAPI v3 规范暴露", severity: "medium", match: (b) => /"openapi"\s*:\s*"3\./i.test(b) },
  { path: "/v2/api-docs", label: "Swagger v2 规范暴露", severity: "medium", match: (b) => /"swagger"\s*:\s*"2\./i.test(b) },
  { path: "/druid/index.html", label: "Alibaba Druid 监控后台暴露", severity: "high", match: (b) => /Druid Stat Index|druid/i.test(b) },
  { path: "/nacos/", label: "Nacos 控制台暴露", severity: "high", match: (b) => /<title>\s*Nacos/i.test(b) || /nacos-console/i.test(b) },
  { path: "/metrics", label: "Prometheus /metrics 指标暴露", severity: "medium", match: (b) => /^#\s+(HELP|TYPE)\s+[a-zA-Z_:]/m.test(b) },
  { path: "/debug/pprof/", label: "Go pprof 调试端点暴露", severity: "high", match: (b) => /Types of profiles available|\/debug\/pprof\//i.test(b) },
  { path: "/phpinfo.php", label: "PHPInfo 调试页暴露", severity: "high", match: (b) => /<title>phpinfo\(\)|PHP Version/i.test(b) },
  { path: "/.DS_Store", label: "macOS .DS_Store 元数据暴露", severity: "low", match: (b) => b.includes("Bud1") },
  { path: "/server-status", label: "Apache server-status 暴露", severity: "medium", match: (b) => /Apache Server Status|Server Version:/i.test(b) },
  { path: "/graphql", label: "GraphQL 端点/调试台暴露", severity: "medium", match: (b) => /GraphiQL|GraphQL Playground|Must provide query string|"errors"/i.test(b) },
  { path: "/backup.zip", label: "备份压缩包 backup.zip 暴露", severity: "critical", match: (b, h) => b.startsWith("PK\x03\x04") || /application\/(zip|octet-stream)/i.test(h.get("content-type") ?? "") },
  { path: "/dump.sql", label: "数据库转储文件 dump.sql 暴露", severity: "critical", match: (b) => /CREATE TABLE|INSERT INTO|-- MySQL dump|-- PostgreSQL database dump/i.test(b) },
  { path: "/.svn/entries", label: "SVN 元数据文件暴露", severity: "high", match: (b) => /^\d+\r?\ndir\r?\n|svn:/m.test(b) },
  { path: "/.htpasswd", label: "HTTP 认证凭据文件 .htpasswd 暴露", severity: "critical", match: (b) => /^[a-zA-Z0-9_.-]+:(\$apr1\$|\$2[aby]\$|\{SHA\}|[A-Za-z0-9./]{13})/m.test(b) },
  { path: "/web.config", label: "IIS web.config 配置文件暴露", severity: "high", match: (b) => /<configuration[\s>]|<system\.webServer>/i.test(b) },
];

export async function runExposureProbes(
  baseUrl: string,
  signal?: AbortSignal,
  stats?: ProbeStats
): Promise<ProbeFinding[]> {
  const baseline = await probeCatchAllBaseline(baseUrl, signal, stats);
  const findings: ProbeFinding[] = [];

  for (const probe of EXPOSURE_PROBES) {
    if (signal?.aborted) break;
    const res = await safeReadOnlyFetch(joinUrl(baseUrl, probe.path), "GET", {
      signal,
      stats,
      redirect: "manual",
    });
    if (!res || res.status !== 200) continue;
    if (matchesBaseline(baseline, res.status, res.body, res.byteLength)) continue;
    if (!probe.match(res.body, res.headers)) continue;

    findings.push(
      attachRawSnapshot(
        {
          ruleCode: "ACTIVE_SENSITIVE_EXPOSURE",
          severity: probe.severity,
          title: `${probe.label} (${probe.path})`,
          summary: `只读探测命中 ${probe.path}（HTTP 200），已排除 SPA 假 200 基线且内容特征匹配。`,
          path: probe.path,
          method: "GET",
          statusCode: res.status,
          evidenceSnippet: maskActiveEvidence(res.body.slice(0, 400)),
          evidenceDetails: {
            probePath: probe.path,
            contentType: res.headers.get("content-type") ?? "",
            byteLength: res.byteLength,
          },
        },
        buildHttpRawSnapshot({
          method: "GET",
          targetUrl: res.targetUrl,
          requestHeaders: res.requestHeaders,
          responseStatus: res.status,
          responseHeaders: res.headers,
          responseBody: res.body,
        })
      )
    );
  }
  return findings;
}

export async function runHeadersCorsProbes(
  baseUrl: string,
  signal?: AbortSignal,
  stats?: ProbeStats
): Promise<ProbeFinding[]> {
  const findings: ProbeFinding[] = [];
  const isHttps = baseUrl.toLowerCase().startsWith("https://");

  const getRes = await safeReadOnlyFetch(joinUrl(baseUrl, "/"), "GET", {
    signal,
    stats,
    redirect: "follow",
    headers: { Origin: CORS_PROBE_ORIGIN },
  });

  if (getRes) {
    const missingHeaders: string[] = [];
    if (!getRes.headers.get("x-content-type-options")) missingHeaders.push("X-Content-Type-Options");
    if (!getRes.headers.get("x-frame-options")) missingHeaders.push("X-Frame-Options");
    if (!getRes.headers.get("content-security-policy")) missingHeaders.push("Content-Security-Policy");
    if (isHttps && !getRes.headers.get("strict-transport-security")) {
      missingHeaders.push("Strict-Transport-Security");
    }

    const versionLeaks: string[] = [];
    for (const hName of ["server", "x-powered-by"]) {
      const val = getRes.headers.get(hName);
      if (val && /\d+\.\d+/.test(val)) {
        versionLeaks.push(`${hName}: ${val}`);
      }
    }

    if (missingHeaders.length > 0 || versionLeaks.length > 0) {
      findings.push(
        attachRawSnapshot(
          {
            ruleCode: "ACTIVE_SECURITY_HEADERS_MISSING",
            severity: "low",
            title: "缺失关键 HTTP 安全响应头或暴露版本指纹",
            summary: `缺失安全头 [${missingHeaders.join(", ") || "无"}]，版本指纹 [${versionLeaks.join("; ") || "无"}]。`,
            path: "/",
            method: "GET",
            statusCode: getRes.status,
            evidenceSnippet: maskActiveEvidence(
              `missing=[${missingHeaders.join(", ")}] leaks=[${versionLeaks.join("; ")}]`
            ),
            evidenceDetails: { missingHeaders, versionLeaks },
          },
          buildHttpRawSnapshot({
            method: "GET",
            targetUrl: getRes.targetUrl,
            requestHeaders: getRes.requestHeaders,
            responseStatus: getRes.status,
            responseHeaders: getRes.headers,
            responseBody: getRes.body,
          })
        )
      );
    }

    const acao = getRes.headers.get("access-control-allow-origin")?.trim();
    const acac = getRes.headers.get("access-control-allow-credentials")?.trim().toLowerCase();
    const reflectsProbe = acao === CORS_PROBE_ORIGIN;
    const wildcardWithCreds = acao === "*" && acac === "true";

    if (reflectsProbe || wildcardWithCreds) {
      findings.push(
        attachRawSnapshot(
          {
            ruleCode: "ACTIVE_CORS_MISCONFIG",
            severity: "high",
            title: reflectsProbe
              ? "CORS 任意 Origin 原样反射"
              : "CORS 通配符 * 与 Allow-Credentials: true 并存",
            summary: `响应返回 ACAO=${acao}，ACAC=${acac ?? "unset"}，存在跨域敏感信息读取风险。`,
            path: "/",
            method: "GET",
            statusCode: getRes.status,
            evidenceSnippet: maskActiveEvidence(
              `Origin: ${CORS_PROBE_ORIGIN} => ACAO: ${acao}; ACAC: ${acac ?? "unset"}`
            ),
            evidenceDetails: { probeOrigin: CORS_PROBE_ORIGIN, acao, acac: acac ?? null },
          },
          buildHttpRawSnapshot({
            method: "GET",
            targetUrl: getRes.targetUrl,
            requestHeaders: getRes.requestHeaders,
            responseStatus: getRes.status,
            responseHeaders: getRes.headers,
            responseBody: getRes.body,
          })
        )
      );
    }
  }

  if (!signal?.aborted) {
    const optRes = await safeReadOnlyFetch(joinUrl(baseUrl, "/"), "OPTIONS", {
      signal,
      stats,
      redirect: "manual",
    });
    if (optRes) {
      const allowRaw = `${optRes.headers.get("allow") ?? ""},${optRes.headers.get("public") ?? ""}`;
      const allowedMethods = new Set(
        allowRaw
          .split(/[,\s]+/)
          .map((m) => m.trim().toUpperCase())
          .filter(Boolean)
      );
      const dangerous = ["TRACE", "TRACK", "PUT", "DELETE"].filter((m) =>
        allowedMethods.has(m)
      );
      if (dangerous.length > 0) {
        findings.push(
          attachRawSnapshot(
            {
              ruleCode: "ACTIVE_DANGEROUS_HTTP_METHOD",
              severity: "medium",
              title: `允许危险 HTTP 方法: ${dangerous.join(", ")}`,
              summary: `OPTIONS / 响应 Allow 头包含非必要或危险方法：${dangerous.join(", ")}。`,
              path: "/",
              method: "OPTIONS",
              statusCode: optRes.status,
              evidenceSnippet: maskActiveEvidence(`Allow: ${optRes.headers.get("allow") ?? ""}`),
              evidenceDetails: { dangerousMethods: dangerous, allowHeader: optRes.headers.get("allow") },
            },
            buildHttpRawSnapshot({
              method: "OPTIONS",
              targetUrl: optRes.targetUrl,
              requestHeaders: optRes.requestHeaders,
              responseStatus: optRes.status,
              responseHeaders: optRes.headers,
              responseBody: optRes.body,
            })
          )
        );
      }
    }
  }

  return findings;
}

export async function runTlsProbe(
  baseUrl: string,
  signal?: AbortSignal,
  stats?: ProbeStats
): Promise<ProbeFinding[]> {
  let parsed: URL;
  try {
    parsed = new URL(baseUrl);
  } catch {
    return [];
  }
  if (parsed.protocol !== "https:") return [];
  if (signal?.aborted) return [];

  const host = parsed.hostname;
  const port = parsed.port ? Number(parsed.port) : 443;
  if (stats) stats.requestsSent += 1;

  return new Promise<ProbeFinding[]>((resolve) => {
    let settled = false;
    const finish = (items: ProbeFinding[]) => {
      if (settled) return;
      settled = true;
      signal?.removeEventListener("abort", onAbort);
      socket.destroy();
      resolve(items);
    };

    const socket = tls.connect({
      host,
      port,
      servername: host,
      rejectUnauthorized: false,
      timeout: REQUEST_TIMEOUT_MS,
    });
    const onAbort = () => finish([]);
    signal?.addEventListener("abort", onAbort, { once: true });

    socket.once("secureConnect", () => {
      const cert = socket.getPeerCertificate();
      const protocol = socket.getProtocol() ?? "unknown";
      const issues: string[] = [];
      let severity: "critical" | "high" | "medium" = "high";

      let daysRemaining: number | null = null;
      if (cert && cert.valid_to) {
        const expiresAt = Date.parse(cert.valid_to);
        if (!Number.isNaN(expiresAt)) {
          daysRemaining = Math.floor((expiresAt - Date.now()) / 86_400_000);
          if (daysRemaining < 0) {
            issues.push(`证书已过期 (${Math.abs(daysRemaining)} 天)`);
            severity = "critical";
          } else if (daysRemaining < 30) {
            issues.push(`证书将于 ${daysRemaining} 天内过期`);
          }
        }
      } else {
        issues.push("未获取到有效对端证书");
      }

      if (/^(SSLv2|SSLv3|TLSv1|TLSv1\.1)$/i.test(protocol)) {
        issues.push(`协商协议过旧 (${protocol} < TLSv1.2)`);
        severity = "critical";
      }

      if (cert && cert.subject && tls.checkServerIdentity(host, cert)) {
        issues.push(`证书域名与目标主机 ${host} 不匹配`);
      }

      if (issues.length === 0) {
        finish([]);
        return;
      }

      const tlsCertDump = JSON.stringify(
        {
          host,
          port,
          protocol,
          validFrom: cert?.valid_from ?? null,
          validTo: cert?.valid_to ?? null,
          daysRemaining,
          subject: cert?.subject ?? null,
          issuer: cert?.issuer ?? null,
          subjectAltName: cert?.subjectaltname ?? null,
          issues,
        },
        null,
        2
      ).slice(0, RAW_SNAPSHOT_MAX_CHARS);

      const tlsRawSnapshot: EphemeralRawPayload = {
        requestHeaders: {
          Host: `${host}:${port}`,
          ServerName: host,
        },
        queryString: "",
        responseHeaders: {
          "x-tls-protocol": protocol,
          "x-cert-valid-to": cert?.valid_to ?? "N/A",
        },
        responseBody: tlsCertDump,
        requestSnippet: `TLS HANDSHAKE ${host}:${port} (SNI=${host})`.slice(
          0,
          RAW_SNAPSHOT_MAX_CHARS
        ),
        responseSnippet: tlsCertDump,
      };

      finish([
        attachRawSnapshot(
          {
            ruleCode: "ACTIVE_TLS_CERT_RISK",
            severity,
            title: `HTTPS TLS/证书风险 (${host}:${port})`,
            summary: issues.join("；"),
            path: "/",
            method: "TLS",
            evidenceSnippet: maskActiveEvidence(
              `protocol=${protocol} valid_to=${cert?.valid_to ?? "N/A"} issues=${issues.join("; ")}`
            ),
            evidenceDetails: {
              host,
              port,
              protocol,
              validTo: cert?.valid_to ?? null,
              daysRemaining,
              issues,
            },
          },
          tlsRawSnapshot
        ),
      ]);
    });

    socket.once("timeout", () => finish([]));
    socket.once("error", () => finish([]));
  });
}

export async function runApiReverifyProbes(
  baseUrl: string,
  candidates: ApiReverifyCandidate[],
  signal?: AbortSignal,
  stats?: ProbeStats
): Promise<ProbeFinding[]> {
  const safeTargets: Array<{ id: string; path: string }> = [];
  const seen = new Set<string>();

  for (const c of candidates) {
    if (c.method.toUpperCase() !== "GET") continue;
    const chosen = !c.pathTemplate.includes("{")
      ? c.pathTemplate
      : c.samplePath && !c.samplePath.includes("{")
        ? c.samplePath
        : null;
    if (!chosen || seen.has(chosen)) continue;
    seen.add(chosen);
    safeTargets.push({ id: c.id, path: chosen });
    if (safeTargets.length >= 15) break;
  }

  const findings: ProbeFinding[] = [];
  for (const target of safeTargets) {
    if (signal?.aborted) break;
    const res = await safeReadOnlyFetch(joinUrl(baseUrl, target.path), "GET", {
      signal,
      stats,
      redirect: "manual",
    });
    if (!res || res.status !== 200 || !res.body) continue;

    const inspected = inspectBodyText(res.body, "response_body", 500);
    const highSensitive = inspected.findings.filter(
      (f) => f.level === "L3" || f.level === "L4"
    );
    if (highSensitive.length === 0) continue;

    const dataTypes = Array.from(new Set(highSensitive.map((f) => f.dataType)));
    const matchedPaths = Array.from(new Set(highSensitive.map((f) => f.jsonPath))).slice(0, 10);
    const totalMatches = highSensitive.reduce((acc, f) => acc + f.matchedCount, 0);

    findings.push(
      attachRawSnapshot(
        {
          ruleCode: "ACTIVE_UNAUTH_API_CONFIRMED",
          severity: "critical",
          title: `去鉴权重放实锤敏感数据泄露 (GET ${target.path})`,
          summary: `不携带 Authorization/Cookie 重放仍返回 HTTP 200，命中 ${dataTypes.join(", ")} 共 ${totalMatches} 处 L3/L4 敏感字段。`,
          path: target.path,
          method: "GET",
          statusCode: res.status,
          evidenceSnippet: maskActiveEvidence(inspected.maskedSnippet),
          evidenceDetails: {
            matchedDataTypes: dataTypes,
            matchedPaths,
            matchedCount: totalMatches,
          },
          endpointId: target.id,
          upgradePassiveSource: true,
        },
        buildHttpRawSnapshot({
          method: "GET",
          targetUrl: res.targetUrl,
          requestHeaders: res.requestHeaders,
          responseStatus: res.status,
          responseHeaders: res.headers,
          responseBody: res.body,
        })
      )
    );
  }

  return findings;
}

export async function detectNucleiBinary(): Promise<{
  available: boolean;
  path: string | null;
}> {
  const envPath = process.env.OCULA_NUCLEI_PATH?.trim();
  if (envPath) {
    try {
      await fs.access(envPath, fsConstants.X_OK);
      return { available: true, path: envPath };
    } catch {
      return { available: false, path: null };
    }
  }
  try {
    const { stdout } = await execFileAsync("which", ["nuclei"], { timeout: 3_000 });
    const found = stdout.trim().split(/\r?\n/)[0]?.trim();
    return found ? { available: true, path: found } : { available: false, path: null };
  } catch {
    return { available: false, path: null };
  }
}

function normalizeNucleiSeverity(raw?: string): "critical" | "high" | "medium" | "low" {
  const s = (raw ?? "").toLowerCase();
  if (s === "critical" || s === "high" || s === "medium" || s === "low") return s;
  return "low";
}

export function parseNucleiJsonl(output: string): ProbeFinding[] {
  const findings: ProbeFinding[] = [];
  for (const rawLine of output.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line.startsWith("{")) continue;
    try {
      const rec = JSON.parse(line) as Record<string, unknown>;
      const info = (rec.info ?? {}) as Record<string, unknown>;
      const templateId = String(rec["template-id"] ?? "unknown-template");
      const name = String(info.name ?? templateId);
      const matchedAt = String(rec["matched-at"] ?? rec.host ?? "/");
      let path = "/";
      let queryString = "";
      try {
        const parsedMatched = new URL(matchedAt);
        path = parsedMatched.pathname || "/";
        queryString = parsedMatched.search ? parsedMatched.search.slice(1) : "";
      } catch {
        path = matchedAt.startsWith("/") ? matchedAt : "/";
      }
      const rawSnippet = [
        templateId,
        info.description ? String(info.description) : "",
        Array.isArray(rec["extracted-results"])
          ? rec["extracted-results"].join(", ")
          : "",
      ]
        .filter(Boolean)
        .join(" | ");

      const nucleiRawRequest =
        typeof rec.request === "string" && rec.request.length > 0
          ? rec.request.slice(0, RAW_SNAPSHOT_MAX_CHARS)
          : `NUCLEI ${templateId} ${matchedAt}`.slice(0, RAW_SNAPSHOT_MAX_CHARS);
      const nucleiRawResponse =
        typeof rec.response === "string" && rec.response.length > 0
          ? rec.response.slice(0, RAW_SNAPSHOT_MAX_CHARS)
          : line.slice(0, RAW_SNAPSHOT_MAX_CHARS);

      const nucleiRawSnapshot: EphemeralRawPayload = {
        requestHeaders: {
          "X-Probe-Engine": "nuclei",
          "X-Template-Id": templateId.slice(0, 256),
        },
        queryString: queryString.slice(0, RAW_SNAPSHOT_MAX_CHARS),
        responseHeaders: {
          "x-nuclei-template": templateId.slice(0, 256),
          "x-nuclei-matched-at": matchedAt.slice(0, 1024),
        },
        responseBody: nucleiRawResponse,
        requestSnippet: nucleiRawRequest,
        responseSnippet: nucleiRawResponse,
      };

      findings.push(
        attachRawSnapshot(
          {
            ruleCode: "ACTIVE_NUCLEI_CVE_MATCH",
            severity: normalizeNucleiSeverity(String(info.severity ?? "low")),
            title: maskActiveEvidence(`Nuclei 命中: ${name} (${templateId})`),
            summary: maskActiveEvidence(String(info.description ?? `命中模板 ${templateId}`)),
            path: maskActiveEvidence(path),
            method: "GET",
            evidenceSnippet: maskActiveEvidence(rawSnippet),
            evidenceDetails: {
              templateId: maskActiveEvidence(templateId),
              matchedAt: maskActiveEvidence(matchedAt),
              tags: Array.isArray(info.tags) ? info.tags.map((t) => String(t)) : [],
            },
          },
          nucleiRawSnapshot
        )
      );
    } catch {
      // Ignore malformed JSONL lines safely
    }
  }
  return findings;
}

export async function runNucleiProbe(
  baseUrl: string,
  signal?: AbortSignal
): Promise<{ findings: ProbeFinding[]; skippedReason?: string }> {
  const detected = await detectNucleiBinary();
  if (!detected.available || !detected.path) {
    return {
      findings: [],
      skippedReason: "未检测到本机 nuclei 可执行文件，已跳过 Nuclei CVE 模板扫描。",
    };
  }
  if (signal?.aborted) {
    return { findings: [], skippedReason: "任务已中止" };
  }

  const args = [
    "-u",
    baseUrl,
    "-tags",
    "exposure,misconfig,cve,tech",
    "-exclude-tags",
    "dos,fuzz,intrusive",
    "-rl",
    "5",
    "-c",
    "3",
    "-timeout",
    "5",
    "-jsonl",
    "-silent",
  ];

  try {
    const { stdout } = await execFileAsync(detected.path, args, {
      timeout: 60_000,
      maxBuffer: 5 * 1024 * 1024,
      signal,
    });
    return { findings: parseNucleiJsonl(stdout) };
  } catch (err) {
    if (signal?.aborted) {
      return { findings: [], skippedReason: "Nuclei 扫描已被用户中止" };
    }
    const stdout =
      typeof err === "object" && err !== null && "stdout" in err
        ? String((err as { stdout?: unknown }).stdout ?? "")
        : "";
    if (stdout.trim()) {
      return { findings: parseNucleiJsonl(stdout) };
    }
    return {
      findings: [],
      skippedReason: `Nuclei 执行异常已安全跳过: ${maskActiveEvidence(String(err))}`,
    };
  }
}
