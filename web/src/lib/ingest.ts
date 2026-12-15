import { BEHAVIOR_RULES, type BehaviorRuleCode } from "./behavior-rules";
import { classify, responseKind } from "./endpoint-kind";
import { recordVisit } from "./behavior";
import { parseAssetAuthority } from "./asset-host";
import type { Prisma, PrismaClient } from "@prisma/client";
import { z } from "zod";
import prisma from "./prisma";
import { TRAVERSAL_RULE } from "./attack-outcome";
import { recordTraversalObservation } from "./attack-observations";
import ephemeralVault, {
  hasRawPayloadContent,
  storePersistentRawEvidence,
  type EphemeralRawPayload,
} from "./ephemeral-vault";
import type {
  AuthType,
  IngestEvent,
  IngestFinding,
  SecuritySignal,
  SecuritySignalType,
  SensitivityLevel,
} from "./protocol";
import {
  extractPathIdTokenSample,
  inspectBodyText,
  isMirroredCacheBuster,
  isPasswordPolicyFinding,
  isReviewedPasswordPolicyResponse,
  isTraceIdentifier,
  maskValue,
  normalizePath,
  sanitizeJsonValue,
  sanitizeText,
} from "./detector";
import { BASIC_AUTH_MASK, WEAK_PASSWORD_MASK } from "./websec";
import { CLEARTEXT_PASSWORD_RULE, isCredentialSubmission } from "./credential-evidence";
import { sanitizeRequestBodyPreview } from "./request-packet";
import {
  BUILTIN_RULE_VERSION,
  detectWhitelistDrift,
  parseLocalOverride,
  toTimestampMs,
} from "./governance";
import {
  LOOPBACK_CLEARTEXT_PASSWORD_TITLE_PREFIX,
  isBenignAuthCredentialShadowFlow,
  isBenignAuthJwtOnlyResponse,
  isBenignAuthJwtResponseSecretHit,
  isHttpsTerminatedLoopbackPlaintextPassword,
  isReviewedPrototypeMockPreviewHit,
} from "./fact-eligibility";

export type PrismaClientLike = Prisma.TransactionClient;

export type BuiltinRuleCode =
  | BehaviorRuleCode
  | "UNAUTH_SENSITIVE_PLAINTEXT"
  | "BULK_SENSITIVE_EXPORT"
  | "QUERY_SENSITIVE_LEAK"
  | "SECRET_KEY_RESPONSE_LEAK"
  | "SHADOW_API_SENSITIVE_FLOW"
  | "EXCESSIVE_PII_EXPOSURE"
  | "IDOR_TRAVERSAL_BURST"
  | "AUTOMATED_REDTEAM_BURST"
  | "WEAK_PASSWORD_LOGIN"
  | "CLEARTEXT_BASIC_AUTH"
  | "CLEARTEXT_PASSWORD_TRANSPORT"
  | "LOGIN_BRUTE_FORCE_BURST"
  | "XSS_ATTACK_DETECTED"
  | "XSS_REFLECTED_CONFIRMED"
  | "SQLI_ATTACK_DETECTED"
  | "SQL_ERROR_RESPONSE_LEAK"
  | "PATH_TRAVERSAL_OR_LFI"
  | "CMD_INJECTION_OR_SSRF"
  | "SENSITIVE_DEBUG_PATH_EXPOSED"
  | "STACK_TRACE_LEAK";

const SIGNAL_TO_RULE_CODE: Record<SecuritySignalType, BuiltinRuleCode> = {
  weak_password: "WEAK_PASSWORD_LOGIN",
  cleartext_basic_auth: "CLEARTEXT_BASIC_AUTH",
  xss_payload: "XSS_ATTACK_DETECTED",
  xss_reflected: "XSS_REFLECTED_CONFIRMED",
  sqli_payload: "SQLI_ATTACK_DETECTED",
  sql_error_leak: "SQL_ERROR_RESPONSE_LEAK",
  path_traversal: "PATH_TRAVERSAL_OR_LFI",
  cmd_injection_or_ssrf: "CMD_INJECTION_OR_SSRF",
  sensitive_debug_path: "SENSITIVE_DEBUG_PATH_EXPOSED",
  stack_trace_leak: "STACK_TRACE_LEAK",
};

const LOGIN_AUTH_PATH_REGEX = /(login|signin|sign-in|auth|oauth|token)/i;
const LOGIN_PASSWORD_KEY_REGEX = /(?:pass(?:word|wd)?|pwd)/i;
const PASSWORD_FIELD_PATH = /(?:^|\.)(?:pass(?:word|wd)?|pwd|(?:login|user|old|new|confirm)[_-]?pass(?:word|wd)?)(?:\[\*\])?$/i;
const LOGIN_BRUTE_FORCE_THRESHOLD = 15;

const LEVEL_RANK: Record<string, number> = {
  L1: 1,
  L2: 2,
  L3: 3,
  L4: 4,
};

const SEVERITY_RANK: Record<string, number> = {
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

const SECRET_DATA_TYPES = new Set([
  "aliyun_ak",
  "aws_ak",
  "private_key",
  "password",
  "secret_key",
  "jwt",
]);

const REDTEAM_PROBE_STATUSES = new Set([401, 403]);
const WINDOW_MS = 60_000;
const RECENT_EVIDENCE_KEEP_COUNT = 20;
const ALREADY_MASKED_PATTERN = /(\*{3,}|\[REDACTED[^\]]*\])/;

interface BuiltinRuleDefault {
  code: BuiltinRuleCode;
  name: string;
  description: string;
  category: string;
  severity: "critical" | "high" | "medium" | "low";
  owaspApiTag: string;
  inTheWild: boolean;
  remediation: string;
}

const BUILTIN_RULE_DEFAULTS: BuiltinRuleDefault[] = [
  ...BEHAVIOR_RULES,
  {
    code: "UNAUTH_SENSITIVE_PLAINTEXT",
    name: "未鉴权接口返回高敏明文数据",
    description: "接口在未鉴权情况下返回 L3/L4 级高敏明文数据。",
    category: "authentication",
    severity: "critical",
    owaspApiTag: "API2:2023",
    inTheWild: false,
    remediation: "强制启用统一鉴权校验并对高敏字段实施服务端脱敏。",
  },
  {
    code: "BULK_SENSITIVE_EXPORT",
    name: "单次响应大批量明文导出敏感数据",
    description: "单次响应的 L3/L4 级敏感数据达到 20 条，手机号按不同号码计数。",
    category: "data_exposure",
    severity: "high",
    owaspApiTag: "API3:2023",
    inTheWild: false,
    remediation: "限制分页上限并启用导出审批与限流审计。",
  },
  {
    code: "QUERY_SENSITIVE_LEAK",
    name: "URL Query 明文传输敏感信息或凭证",
    description: "在 URL Query 参数中明文传递敏感信息或凭据。",
    category: "data_exposure",
    severity: "high",
    owaspApiTag: "API3:2023",
    inTheWild: false,
    remediation: "将敏感参数迁移至 HTTPS 请求体或标准鉴权头。",
  },
  {
    code: "SECRET_KEY_RESPONSE_LEAK",
    name: "接口响应泄露密钥、私钥或密码字段",
    description: "接口响应体泄露云 AK、私钥、JWT、密码或密钥字段。",
    category: "secret_leak",
    severity: "critical",
    owaspApiTag: "API3:2023",
    inTheWild: false,
    remediation: "从响应模型剔除密钥字段并立即吊销轮换已泄露凭据。",
  },
  {
    code: "SHADOW_API_SENSITIVE_FLOW",
    name: "影子接口携带高敏数据流转",
    description: "未纳管接口存在 L3/L4 数据流转。携带明确凭据的成功 GET 请求仅返回 1–4 条手机号且无其他安全信号时，默认按中危处理。",
    category: "inventory",
    severity: "high",
    owaspApiTag: "API9:2023",
    inTheWild: false,
    remediation: "核实接口归属，下线废弃端点或补录台账并纳入统一鉴权。",
  },
  {
    code: "EXCESSIVE_PII_EXPOSURE",
    name: "过度数据暴露：单接口暴露多类高敏字段",
    description: "同一接口响应同时出现 3 种及以上不同敏感数据类型。",
    category: "data_exposure",
    severity: "medium",
    owaspApiTag: "API3:2023",
    inTheWild: false,
    remediation: "按场景裁剪响应 DTO，遵循数据最小化原则。",
  },
  {
    code: "IDOR_TRAVERSAL_BURST",
    name: "高频不同 ID 遍历敏感接口（疑似 IDOR）",
    description: "60 秒内同一主体对同一路径参数敏感接口遍历 30 个及以上不同对象 ID。",
    category: "authorization",
    severity: "high",
    owaspApiTag: "API1:2023",
    inTheWild: false,
    remediation: "实施对象级权限校验（BOLA/IDOR）并对遍历行为限流封禁。",
  },
  {
    code: "AUTOMATED_REDTEAM_BURST",
    name: "短时高频鉴权失败",
    description: "60 秒内同一资产上的同一来源触发 25 次及以上 HTTP 401 或 403。",
    category: "threat_detection",
    severity: "medium",
    owaspApiTag: "API4:2023",
    inTheWild: true,
    remediation: "启用 WAF 限流/封禁，关闭非必要调试端点并核查认证日志。",
  },
  {
    code: "WEAK_PASSWORD_LOGIN",
    name: "登录/改密请求使用常见弱口令",
    description: "登录、认证或改密请求命中常见 Top-100+ 弱口令字典。",
    category: "authentication",
    severity: "high",
    owaspApiTag: "API2:2023",
    inTheWild: true,
    remediation: "强制密码复杂度与弱口令黑名单拦截，推动存量弱口令改密并启用 MFA。",
  },
  {
    code: "CLEARTEXT_BASIC_AUTH",
    name: "使用 HTTP Basic Auth 明文传输认证凭据",
    description: "请求使用 HTTP Basic Auth（Base64 可逆编码）传输认证凭据。",
    category: "authentication",
    severity: "medium",
    owaspApiTag: "API2:2023",
    inTheWild: false,
    remediation: "弃用 Basic Auth，升级至短生命周期 OAuth2 / JWT Bearer Token 并强制 HTTPS。",
  },
  CLEARTEXT_PASSWORD_RULE,
  {
    code: "LOGIN_BRUTE_FORCE_BURST",
    name: "登录/认证接口高频爆破试探",
    description: "60 秒内单源对登录/认证接口发起 15 次及以上高频爆破试探。",
    category: "behavior_anomaly",
    severity: "high",
    owaspApiTag: "API4:2023",
    inTheWild: true,
    remediation: "对登录接口启用 IP/账号维度的速率限制、失败锁定与验证码挑战。",
  },
  {
    code: "XSS_ATTACK_DETECTED",
    name: "请求参数或内容包含跨站脚本（XSS）攻击载荷",
    description: "请求参数、请求头或请求体中检测到跨站脚本 XSS 攻击载荷。",
    category: "web_attack",
    severity: "medium",
    owaspApiTag: "OWASP-A03",
    inTheWild: false,
    remediation: "对输入实施白名单校验，输出至 HTML/JS 上下文时严格转义并配置 CSP。",
  },
  {
    code: "XSS_REFLECTED_CONFIRMED",
    name: "反射型 XSS 实锤：攻击载荷在 200 响应中未转义原样回显",
    description: "请求携带的 XSS 载荷在 HTTP 200 响应中未转义原样回显。",
    category: "web_attack",
    severity: "critical",
    owaspApiTag: "OWASP-A03",
    inTheWild: true,
    remediation: "立即对响应中的用户输入做 HTML 实体编码，并配置严格 CSP 与 nosniff。",
  },
  {
    code: "SQLI_ATTACK_DETECTED",
    name: "请求携带 SQL 注入攻击载荷",
    description: "请求中检测到 UNION SELECT、永真条件、时间盲注或堆叠查询等 SQL 注入载荷。",
    category: "web_attack",
    severity: "high",
    owaspApiTag: "OWASP-A03",
    inTheWild: true,
    remediation: "全面使用参数化查询或 ORM 绑定变量，严禁字符串拼接 SQL。",
  },
  {
    code: "SQL_ERROR_RESPONSE_LEAK",
    name: "服务端响应泄露底层数据库 SQL 错误信息",
    description: "服务端响应体直接返回底层数据库语法或执行报错信息。",
    category: "info_exposure",
    severity: "high",
    owaspApiTag: "OWASP-A05",
    inTheWild: false,
    remediation: "统一拦截数据库异常并返回脱敏错误码，详细报错仅记录在服务端日志。",
  },
  {
    code: "PATH_TRAVERSAL_OR_LFI",
    name: "请求命中路径穿越或任意文件读取特征",
    description: "请求路径、参数或请求体中包含 ../、/etc/passwd 或 win.ini 等目录穿越特征。",
    category: "web_attack",
    severity: "high",
    owaspApiTag: "OWASP-A01",
    inTheWild: true,
    remediation: "禁止直接拼接用户输入至文件路径，使用白名单映射并校验规范化根目录。",
  },
  {
    code: "CMD_INJECTION_OR_SSRF",
    name: "请求命中命令注入、JNDI 或云元数据 SSRF 攻击特征",
    description: "请求命中系统命令注入、Log4j/JNDI 或云元数据 SSRF 攻击特征。",
    category: "web_attack",
    severity: "critical",
    owaspApiTag: "OWASP-A10",
    inTheWild: true,
    remediation: "禁止直接调用系统 Shell、升级 JNDI 组件并限制出向域名与云元数据访问。",
  },
  {
    code: "SENSITIVE_DEBUG_PATH_EXPOSED",
    name: "敏感配置或调试管理路径返回 200 暴露",
    description: "/.env、/.git、/actuator、/swagger 等敏感配置或调试路径返回 200 暴露。",
    category: "info_exposure",
    severity: "high",
    owaspApiTag: "API9:2023",
    inTheWild: true,
    remediation: "生产环境关闭调试端点并拦截隐藏文件访问，轮换可能泄露的凭据。",
  },
  {
    code: "STACK_TRACE_LEAK",
    name: "服务端响应泄露完整代码异常堆栈或框架调试页",
    description: "服务端响应泄露代码异常调用栈或框架 Debug 页面。",
    category: "info_exposure",
    severity: "medium",
    owaspApiTag: "OWASP-A05",
    inTheWild: false,
    remediation: "关闭生产环境 Debug 模式，使用统一错误拦截器返回标准化错误响应。",
  },
];

interface IdorEntry {
  ts: number;
  idToken: string;
}

interface ProbeBucket {
  timestamps: number[];
  lastSeenAt: number;
  reported: boolean;
}

export class SlidingWindowStore {
  private idorBuckets = new Map<string, IdorEntry[]>();
  private probeBuckets = new Map<string, ProbeBucket>();
  private loginBruteBuckets = new Map<string, number[]>();

  recordIdorHit(key: string, idToken: string, nowMs: number, windowMs = WINDOW_MS): number {
    const cutoff = nowMs - windowMs;
    const prev = this.idorBuckets.get(key) ?? [];
    const next = prev.filter((item) => item.ts >= cutoff);
    next.push({ ts: nowMs, idToken });
    this.idorBuckets.set(key, next);
    return new Set(next.map((item) => item.idToken)).size;
  }

  recordProbeHit(key: string, nowMs: number, windowMs = WINDOW_MS): number {
    const previous = this.probeBuckets.get(key);
    const lastSeenAt = Math.max(nowMs, previous?.lastSeenAt ?? nowMs);
    const cutoff = lastSeenAt - windowMs;
    if (nowMs < cutoff) return 0;

    if (previous?.reported && previous.lastSeenAt >= cutoff) {
      previous.lastSeenAt = lastSeenAt;
      return 0;
    }

    const timestamps = (previous?.timestamps ?? []).filter((ts) => ts >= cutoff);
    timestamps.push(nowMs);
    const reported = timestamps.length >= 25;
    this.probeBuckets.set(key, { timestamps: reported ? [] : timestamps, lastSeenAt, reported });
    return reported ? timestamps.length : 0;
  }

  recordLoginBruteHit(key: string, nowMs: number, windowMs = WINDOW_MS): number {
    const cutoff = nowMs - windowMs;
    const prev = this.loginBruteBuckets.get(key) ?? [];
    const next = prev.filter((ts) => ts >= cutoff);
    next.push(nowMs);
    this.loginBruteBuckets.set(key, next);
    return next.length;
  }

  clear(): void {
    this.idorBuckets.clear();
    this.probeBuckets.clear();
    this.loginBruteBuckets.clear();
  }
}

const defaultWindowStore = new SlidingWindowStore();

export function resetSlidingWindows(): void {
  defaultWindowStore.clear();
}

export interface PriorityScoreInput {
  severity: string;
  exposure?: string;
  environment?: string;
  authType?: string;
  isShadow?: boolean;
  inTheWild?: boolean;
  maxAffectedRecords?: number;
  occurrenceCount?: number;
  reopenCount?: number;
}

export function computePriorityScore(input: PriorityScoreInput): number {
  let score = 0;

  switch (input.severity) {
    case "critical":
      score += 50;
      break;
    case "high":
      score += 36;
      break;
    case "medium":
      score += 22;
      break;
    default:
      score += 10;
      break;
  }

  if (input.exposure === "public") score += 14;
  else if (input.exposure === "unknown" || !input.exposure) score += 5;
  else score += 2;

  if (input.environment === "prod") score += 8;
  else if (input.environment === "unknown" || !input.environment) score += 3;
  else score += 1;

  if (input.authType === "none") score += 10;
  if (input.isShadow) score += 6;
  if (input.inTheWild) score += 8;

  const records = input.maxAffectedRecords ?? 0;
  if (records >= 100) score += 10;
  else if (records >= 20) score += 7;
  else if (records >= 5) score += 4;
  else if (records >= 1) score += 2;

  const occurrences = input.occurrenceCount ?? 1;
  if (occurrences >= 50) score += 5;
  else if (occurrences >= 10) score += 3;
  else if (occurrences >= 3) score += 1;

  const reopens = input.reopenCount ?? 0;
  if (reopens > 0) score += Math.min(8, reopens * 4);

  return Math.max(0, Math.min(100, Math.round(score)));
}

function isHighSensitivity(level: string): boolean {
  return (LEVEL_RANK[level] ?? 0) >= 3;
}

function higherLevel(a: string, b: string): SensitivityLevel {
  const result = (LEVEL_RANK[b] ?? 0) > (LEVEL_RANK[a] ?? 0) ? b : a;
  if (result === "L1" || result === "L2" || result === "L3" || result === "L4") {
    return result;
  }
  return "L2";
}

function maxDate(a: Date, b: Date): Date {
  return b.getTime() > a.getTime() ? b : a;
}

function dedupeStrings(existing: unknown, incoming: string[], limit = 500): string[] {
  const set = new Set<string>();
  if (Array.isArray(existing)) {
    for (const item of existing) {
      if (typeof item === "string" && item.length > 0) set.add(item);
    }
  }
  for (const item of incoming) {
    if (typeof item === "string" && item.length > 0) set.add(item);
  }
  return Array.from(set).slice(0, limit);
}

function mergeStatusCodes(existing: unknown, statusCode: number): Record<string, number> {
  const result: Record<string, number> = {};
  if (existing && typeof existing === "object" && !Array.isArray(existing)) {
    for (const [k, v] of Object.entries(existing as Record<string, unknown>)) {
      if (typeof v === "number" && Number.isFinite(v)) {
        result[k] = v;
      }
    }
  }
  const key = String(statusCode);
  result[key] = (result[key] ?? 0) + 1;
  return result;
}

function forceMaskSample(dataType: string, rawSample: string): string {
  if (!rawSample) return "";
  const sanitized = sanitizeText(rawSample);
  if (ALREADY_MASKED_PATTERN.test(sanitized)) {
    return sanitized.slice(0, 256);
  }
  return maskValue(dataType, sanitized).slice(0, 256);
}

function sanitizeFindings(findings: IngestFinding[]): IngestFinding[] {
  return findings.map((f) => ({
    ...f,
    jsonPath: sanitizeText(f.jsonPath),
    maskedSample: forceMaskSample(f.dataType, f.maskedSample),
  }));
}

function sanitizeSecuritySignals(signals: SecuritySignal[] | undefined): SecuritySignal[] {
  if (!Array.isArray(signals) || signals.length === 0) return [];
  return signals.slice(0, 50).map((s) => ({
    signalType: s.signalType,
    direction: s.direction,
    location: sanitizeText(s.location).slice(0, 256),
    // Defense-in-depth redline: NEVER persist raw password or Basic credential text
    sampleSnippet:
      s.signalType === "weak_password"
        ? WEAK_PASSWORD_MASK
        : s.signalType === "cleartext_basic_auth"
          ? BASIC_AUTH_MASK
          : sanitizeText(s.sampleSnippet ?? "").slice(0, 256),
  }));
}

function sanitizeEventEvidencePayload(
  event: IngestEvent,
  sanitizedFindings: IngestFinding[],
  sanitizedSignals: SecuritySignal[]
): {
  maskedRequestJson: Prisma.InputJsonObject;
  maskedResponseSnippet: string | null;
} {
  const sanitizedRequest = sanitizeJsonValue(event.maskedRequest ?? {}) as Record<string, unknown>;
  const bodyPreview = sanitizeRequestBodyPreview(event.maskedRequest?.bodyPreview);
  const sanitizedSamples = sanitizedFindings
    .map((f) => f.maskedSample)
    .filter((s) => s.length > 0)
    .slice(0, 50);

  const requestPayload: Record<string, unknown> = {
    queryKeys: Array.isArray(sanitizedRequest.queryKeys) ? sanitizedRequest.queryKeys : [],
    headerKeys: Array.isArray(sanitizedRequest.headerKeys) ? sanitizedRequest.headerKeys : [],
    maskedQuery:
      typeof sanitizedRequest.maskedQuery === "string"
        ? sanitizeText(sanitizedRequest.maskedQuery)
        : "",
    contentType:
      typeof sanitizedRequest.contentType === "string"
        ? sanitizeText(sanitizedRequest.contentType)
        : "",
    ...(sanitizedSamples.length > 0 ? { maskedSamples: sanitizedSamples } : {}),
    ...(sanitizedSignals.length > 0 ? { securitySignals: sanitizedSignals } : {}),
    ...(bodyPreview ? { bodyPreview } : {}),
  };

  const snippet = event.maskedResponseSnippet
    ? sanitizeText(event.maskedResponseSnippet).slice(0, 4096)
    : null;

  return {
    maskedRequestJson: requestPayload as Prisma.InputJsonObject,
    maskedResponseSnippet: snippet,
  };
}

interface WhitelistRecord {
  id?: string;
  scope: string;
  assetId: string | null;
  endpointId: string | null;
  ruleCode: string | null;
  jsonPath: string | null;
  status?: string;
  expiresAt?: Date | string | null;
  hitCount?: number;
  lastHitAt?: Date | string | null;
  driftReason?: string | null;
  baselineSignatureJson?: unknown;
}

async function evaluateWhitelistExemption(
  db: PrismaClientLike,
  whitelists: WhitelistRecord[],
  assetId: string,
  endpointId: string,
  ruleCode: string,
  matchedFindings: IngestFinding[],
  eventFindings: IngestFinding[],
  matchedSignals: SecuritySignal[],
  affectedRecords: number,
  nowMs: number,
  occurredAt: Date
): Promise<boolean> {
  const matchedLocations = [
    ...matchedFindings.map((f) => f.jsonPath),
    ...matchedSignals.map((s) => s.location),
  ];
  const findingsForDrift =
    matchedFindings.length > 0 ? matchedFindings : eventFindings;

  for (const w of whitelists) {
    if ((w.status ?? "active") !== "active") continue;

    let scopeMatched = false;
    if (w.scope === "global") {
      scopeMatched = true;
    } else if (w.scope === "asset") {
      scopeMatched = w.assetId === assetId;
    } else if (w.scope === "endpoint") {
      scopeMatched = w.endpointId === endpointId;
    } else if (w.scope === "rule") {
      scopeMatched = w.ruleCode === ruleCode;
    }

    if (!scopeMatched) continue;
    if (w.assetId && w.assetId !== assetId) continue;
    if (w.endpointId && w.endpointId !== endpointId) continue;
    if (w.ruleCode && w.ruleCode !== ruleCode) continue;
    if (w.jsonPath) {
      if (
        matchedLocations.length === 0 ||
        !matchedLocations.every((loc) => loc === w.jsonPath)
      ) {
        continue;
      }
    }

    // 1. TTL expiry check
    const expiresAtMs = toTimestampMs(w.expiresAt);
    if (expiresAtMs !== null && expiresAtMs <= nowMs) {
      w.status = "expired";
      if (w.id && typeof db.ingestWhitelist?.update === "function") {
        await db.ingestWhitelist.update({
          where: { id: w.id },
          data: { status: "expired" },
        });
      }
      continue;
    }

    // 2. Baseline drift circuit-breaker check
    const drift = detectWhitelistDrift(
      w.baselineSignatureJson,
      findingsForDrift,
      affectedRecords
    );
    if (drift.drifted) {
      w.status = "drifted";
      w.driftReason = drift.reason;
      if (w.id && typeof db.ingestWhitelist?.update === "function") {
        await db.ingestWhitelist.update({
          where: { id: w.id },
          data: {
            status: "drifted",
            driftReason: drift.reason,
          },
        });
      }
      continue;
    }

    // 3. Passed checks -> increment hit counter & lastHitAt, exempt this rule hit
    w.hitCount = (w.hitCount ?? 0) + 1;
    w.lastHitAt = occurredAt;
    if (w.id && typeof db.ingestWhitelist?.update === "function") {
      await db.ingestWhitelist.update({
        where: { id: w.id },
        data: {
          hitCount: { increment: 1 },
          lastHitAt: occurredAt,
        },
      });
    }
    return true;
  }
  return false;
}

const MANAGEMENT_MONITOR_PATH = "/custom-app/api/v1/internal/management/service-monitor";
const MANAGEMENT_SCHEDULER_PATH =
  "/custom-app/api/v1/internal/management/operations/content/scheduled";
const MANAGEMENT_SIGNING_HEADERS = [
  "x-management-key",
  "x-management-time",
  "x-management-nonce",
  "x-management-actor",
  "x-management-signature",
];

const REVIEWED_SERVICE_ROUTES = new Set([
  "tbtparent.me GET /projects/{id}",
  "www.counttech.cloud GET /api/admins",
  "tbtparent.me POST /api/auth",
  "tbtparent.me GET /api/system/system-config",
  "tbtparent.me POST /surveys/api/auth/login",
  "tbtparent.me POST /task-sprite/admin/login",
  "www.counttech.cloud POST /api/auth/login",
  "www.counttech.cloud POST /api/user/auth",
  "www.counttech.cloud GET /api/user/info",
  "www.counttech.cloud POST /api/visitor/apply",
  "www.counttech.cloud GET /api/visitor/latest-record",
  "www.counttech.cloud GET /api/visitor/list",
]);
const PREVIEW_BUNDLE_PATH = /^\/task-sprite\/library\/preview-sandbox\/[\w-]+\.[\w-]+\/bundle\/.+$/;

type ObservedAuthType = AuthType | "management_signature" | "signed_link";

function filterSignedManagementFindings(event: IngestEvent, findings: IngestFinding[]): IngestFinding[] {
  let hasNumericDuration = false;
  if (event.rawPath === MANAGEMENT_MONITOR_PATH && event.maskedResponseSnippet &&
      findings.some((finding) => finding.jsonPath === "$.requests.durationSum")) {
    try {
      const body = JSON.parse(event.maskedResponseSnippet);
      hasNumericDuration = Number.isFinite(body?.requests?.durationSum);
    } catch {
      // Keep the finding when the sampled response does not establish a numeric metric.
    }
  }

  return findings.filter((finding) => {
    if (finding.direction === "header" &&
        (finding.jsonPath === "$.header.x-management-signature" ||
         finding.jsonPath === "$.header.x-management-nonce") &&
        (finding.dataType === "cn_phone" || finding.dataType === "bank_card")) {
      return false;
    }
    return !(hasNumericDuration && finding.direction === "response_body" &&
      finding.jsonPath === "$.requests.durationSum" && finding.dataType === "cn_phone");
  });
}

interface RuleHit {
  behavior?: Prisma.InputJsonObject;
  code: BuiltinRuleCode;
  affectedRecords: number;
  matchedFindings: IngestFinding[];
  matchedSignals?: SecuritySignal[];
  severityOverride?: string;
  titleOverride?: string;
}

const ReviewedSuccessResponses = z.object({
  reviewedSuccessResponses: z.array(z.object({
    host: z.string().min(1),
    method: z.enum(["GET", "POST"]),
    path: z.string().startsWith("/"),
    marker: z.enum(["success_true", "code_success"]),
    fields: z.array(z.object({ path: z.string().startsWith("$."), type: z.string().min(1) })).min(1),
  })).max(30),
});

function isReviewedSuccessResponse(config: unknown, event: IngestEvent, hit: RuleHit): boolean {
  if (
    event.statusCode !== 200 || !event.maskedResponseSnippet ||
    !hit.matchedFindings.length || hit.matchedSignals?.length ||
    hit.matchedFindings.some((finding) => finding.direction !== "response_body" || finding.matchedCount !== 1)
  ) {
    return false;
  }
  const parsed = ReviewedSuccessResponses.safeParse(config);
  if (!parsed.success) return false;
  const cases = parsed.data.reviewedSuccessResponses.filter((item) =>
    item.host === event.host.trim().toLowerCase() &&
    item.method === event.method.trim().toUpperCase() &&
    item.path === event.rawPath && item.path === event.normalizedPath
  );
  if (!cases.length) return false;

  let body: { success?: unknown; code?: unknown } | null;
  try {
    body = JSON.parse(event.maskedResponseSnippet);
  } catch {
    return false;
  }
  return cases.some((item) =>
    (item.marker === "success_true" ? body?.success === true : body?.code === "SUCCESS") &&
    hit.matchedFindings.every((finding) => item.fields.some((field) =>
      field.path === finding.jsonPath && field.type === finding.dataType
    ))
  );
}

function countBulkResponseFindings(
  event: Pick<IngestEvent, "responseDistinctPhoneCount" | "responseBytes" | "ephemeralRaw">,
  responseFindings: IngestFinding[],
): number {
  let phoneOccurrences = 0;
  let others = 0;
  for (const finding of responseFindings) {
    if (finding.dataType === "cn_phone") phoneOccurrences += finding.matchedCount;
    else others += finding.matchedCount;
  }
  if (phoneOccurrences === 0) return others;
  if (event.responseDistinctPhoneCount !== undefined) {
    return others + Math.min(phoneOccurrences, event.responseDistinctPhoneCount);
  }

  // Older Agents may provide complete evidence instead of the count. Masked samples
  // and clipped snapshots cannot establish how many different phones were present.
  const raw = event.ephemeralRaw;
  const body = raw?.responseBody || raw?.responseSnippet;
  if (!body || raw?.truncated || (event.responseBytes > 0 && Buffer.byteLength(body) < event.responseBytes)) return others;
  const inspected = inspectBodyText(body, "response_body", 0);
  const inspectedOccurrences = inspected.findings.reduce((total, finding) =>
    total + (finding.dataType === "cn_phone" ? finding.matchedCount : 0), 0);
  return others + (inspectedOccurrences === phoneOccurrences ? inspected.distinctPhoneCount : 0);
}

function evaluateBuiltinRules(
  event: Omit<IngestEvent, "authType"> & { authType: ObservedAuthType },
  findings: IngestFinding[],
  signals: SecuritySignal[],
  endpoint: { id: string; assetId: string; normalizedPath: string; isShadow: boolean },
  occurredAtMs: number,
  windowStore: SlidingWindowStore
): RuleHit[] {
  const hits: RuleHit[] = [];

  if (event.plaintextHttp && isCredentialSubmission(event.method, endpoint.normalizedPath)) {
    const passwords = findings.filter((finding) => finding.direction === "request_body" &&
      finding.dataType === "password" && PASSWORD_FIELD_PATH.test(finding.jsonPath));
    if (passwords.length > 0) {
      const normalizedMethod = event.method.trim().toUpperCase();
      const maskedRequestRecord = event.maskedRequest as
        | (IngestEvent["maskedRequest"] & { transport?: string })
        | undefined;
      const isLoopbackAfterHttps = isHttpsTerminatedLoopbackPlaintextPassword({
        plaintextHttp: event.plaintextHttp,
        transport: maskedRequestRecord?.transport,
        requestHeaders: event.ephemeralRaw?.requestHeaders,
      });
      hits.push({
        code: CLEARTEXT_PASSWORD_RULE.code,
        affectedRecords: passwords.reduce((total, finding) => total + finding.matchedCount, 0),
        matchedFindings: passwords,
        ...(isLoopbackAfterHttps
          ? {
              severityOverride: "low",
              titleOverride: `${LOOPBACK_CLEARTEXT_PASSWORD_TITLE_PREFIX} (${normalizedMethod} ${endpoint.normalizedPath})`,
            }
          : {}),
      });
    }
  }

  const responseFindings = findings.filter((f) => f.direction === "response_body");
  const highFindings = findings.filter((f) => isHighSensitivity(f.level));
  const responseHighFindings = responseFindings.filter((f) => isHighSensitivity(f.level));
  const parsedAuthority = parseAssetAuthority(event.host);
  const canonicalHost = parsedAuthority
    ? parsedAuthority.port === 0
      ? parsedAuthority.host
      : `${parsedAuthority.host}:${parsedAuthority.port}`
    : event.host;
  const isReviewedPrototypeMock = isReviewedPrototypeMockPreviewHit({
    host: canonicalHost,
    method: event.method,
    pathTemplate: endpoint.normalizedPath,
    responseSnippet: event.ephemeralRaw?.responseSnippet || event.maskedResponseSnippet,
    responseDataTypes: responseFindings.map((f) => f.dataType),
  });
  const isBenignAuthJwtOnly = isBenignAuthJwtOnlyResponse(
    endpoint.normalizedPath,
    responseHighFindings.map((f) => f.dataType)
  );

  // 1. UNAUTH_SENSITIVE_PLAINTEXT
  if (
    !isReviewedPrototypeMock &&
    !isBenignAuthJwtOnly &&
    event.authType === "none" &&
    responseHighFindings.length > 0
  ) {
    const total = responseHighFindings.reduce((sum, f) => sum + f.matchedCount, 0);
    hits.push({
      code: "UNAUTH_SENSITIVE_PLAINTEXT",
      affectedRecords: Math.max(1, total),
      matchedFindings: responseHighFindings,
    });
  }

  // 2. BULK_SENSITIVE_EXPORT
  const responseHighTotal = countBulkResponseFindings(event, responseHighFindings);
  if (responseHighTotal >= 20) {
    hits.push({
      code: "BULK_SENSITIVE_EXPORT",
      affectedRecords: responseHighTotal,
      matchedFindings: responseHighFindings,
    });
  }

  // 3. QUERY_SENSITIVE_LEAK
  const queryFindings = findings.filter((f) => f.direction === "query");
  if (queryFindings.length > 0) {
    hits.push({
      code: "QUERY_SENSITIVE_LEAK",
      affectedRecords: Math.max(
        1,
        queryFindings.reduce((sum, f) => sum + f.matchedCount, 0)
      ),
      matchedFindings: queryFindings,
    });
  }

  // 4. SECRET_KEY_RESPONSE_LEAK
  const secretFindings = responseFindings.filter((f) => SECRET_DATA_TYPES.has(f.dataType));
  if (
    secretFindings.length > 0 &&
    !isBenignAuthJwtResponseSecretHit(
      endpoint.normalizedPath,
      secretFindings.map((f) => f.dataType)
    )
  ) {
    hits.push({
      code: "SECRET_KEY_RESPONSE_LEAK",
      affectedRecords: Math.max(
        1,
        secretFindings.reduce((sum, f) => sum + f.matchedCount, 0)
      ),
      matchedFindings: secretFindings,
    });
  }

  // 5. SHADOW_API_SENSITIVE_FLOW
  if (
    !isReviewedPrototypeMock &&
    endpoint.isShadow &&
    highFindings.length > 0 &&
    !isBenignAuthCredentialShadowFlow(endpoint.normalizedPath, highFindings)
  ) {
    hits.push({
      code: "SHADOW_API_SENSITIVE_FLOW",
      affectedRecords: Math.max(
        1,
        highFindings.reduce((sum, f) => sum + f.matchedCount, 0)
      ),
      matchedFindings: highFindings,
    });
  }

  // 6. EXCESSIVE_PII_EXPOSURE
  const distinctResponseTypes = new Set(responseFindings.map((f) => f.dataType));
  if (distinctResponseTypes.size >= 3) {
    hits.push({
      code: "EXCESSIVE_PII_EXPOSURE",
      affectedRecords: Math.max(
        distinctResponseTypes.size,
        responseFindings.reduce((sum, f) => sum + f.matchedCount, 0)
      ),
      matchedFindings: responseFindings,
    });
  }

  // 7. IDOR_TRAVERSAL_BURST
  const hasPathParam =
    endpoint.normalizedPath.includes("{id}") || endpoint.normalizedPath.includes("{uuid}");
  const idToken =
    event.idTokenSample && event.idTokenSample.trim().length > 0
      ? event.idTokenSample.trim()
      : extractPathIdTokenSample(event.rawPath);

  if (hasPathParam && idToken && responseFindings.length > 0) {
    const subjects: string[] = [];
    if (event.actorHash && event.actorHash.trim().length > 0) {
      subjects.push(`actor:${event.actorHash.trim()}`);
    }
    if (event.sourceIp && event.sourceIp.trim().length > 0) {
      subjects.push(`ip:${event.sourceIp.trim()}`);
    }

    let maxDistinctIds = 0;
    for (const subject of subjects) {
      const bucketKey = `${subject}::${endpoint.id}`;
      const distinctCount = windowStore.recordIdorHit(bucketKey, idToken, occurredAtMs);
      if (distinctCount > maxDistinctIds) {
        maxDistinctIds = distinctCount;
      }
    }

    if (maxDistinctIds >= 30) {
      hits.push({
        code: "IDOR_TRAVERSAL_BURST",
        affectedRecords: maxDistinctIds,
        matchedFindings: responseFindings,
      });
    }
  }

  // 8. AUTOMATED_REDTEAM_BURST
  if (REDTEAM_PROBE_STATUSES.has(event.statusCode)) {
    const probeKey =
      event.sourceIp && event.sourceIp.trim().length > 0
        ? `ip:${event.sourceIp.trim()}`
        : event.actorHash && event.actorHash.trim().length > 0
          ? `actor:${event.actorHash.trim()}`
          : "";
    if (probeKey) {
      const probeCount = windowStore.recordProbeHit(`${endpoint.assetId}:${probeKey}`, occurredAtMs);
      if (probeCount > 0) {
        hits.push({
          code: "AUTOMATED_REDTEAM_BURST",
          affectedRecords: probeCount,
          matchedFindings: findings,
        });
      }
    }
  }

  // 9..18. SecuritySignal-driven rules (10 rules mapped 1:1 from SecuritySignalType)
  const groupedSignals = new Map<SecuritySignalType, SecuritySignal[]>();
  for (const sig of signals) {
    const list = groupedSignals.get(sig.signalType) ?? [];
    list.push(sig);
    groupedSignals.set(sig.signalType, list);
  }
  if (event.authType === "basic" && !groupedSignals.has("cleartext_basic_auth")) {
    groupedSignals.set("cleartext_basic_auth", [
      {
        signalType: "cleartext_basic_auth",
        direction: "header",
        location: "$.header.authorization",
        sampleSnippet: BASIC_AUTH_MASK,
      },
    ]);
  }
  for (const [signalType, sigList] of groupedSignals.entries()) {
    const ruleCode = SIGNAL_TO_RULE_CODE[signalType];
    if (!ruleCode) continue;
    hits.push({
      code: ruleCode,
      affectedRecords: Math.max(1, sigList.length),
      matchedFindings: [],
      matchedSignals: sigList,
    });
  }

  // 19. LOGIN_BRUTE_FORCE_BURST (60s window, >= 15 attempts from single source on login/auth endpoints)
  const isLoginAuthPath =
    LOGIN_AUTH_PATH_REGEX.test(endpoint.normalizedPath) ||
    LOGIN_AUTH_PATH_REGEX.test(event.rawPath);
  if (isLoginAuthPath) {
    const hasPasswordKey =
      (event.requestKeys ?? []).some((k) => LOGIN_PASSWORD_KEY_REGEX.test(k)) ||
      (event.maskedRequest?.queryKeys ?? []).some((k) => LOGIN_PASSWORD_KEY_REGEX.test(k)) ||
      findings.some((f) => f.dataType === "password") ||
      groupedSignals.has("weak_password");
    const isAuthFailureOrPasswordSubmit =
      event.statusCode === 401 || event.statusCode === 403 || hasPasswordKey;

    if (isAuthFailureOrPasswordSubmit) {
      const bruteKey =
        event.sourceIp && event.sourceIp.trim().length > 0
          ? `ip:${event.sourceIp.trim()}`
          : event.actorHash && event.actorHash.trim().length > 0
            ? `actor:${event.actorHash.trim()}`
            : "";
      if (bruteKey) {
        const bruteCount = windowStore.recordLoginBruteHit(bruteKey, occurredAtMs);
        if (bruteCount >= LOGIN_BRUTE_FORCE_THRESHOLD) {
          hits.push({
            code: "LOGIN_BRUTE_FORCE_BURST",
            affectedRecords: bruteCount,
            matchedFindings: findings,
            matchedSignals: signals,
          });
        }
      }
    }
  }

  return hits;
}

async function upsertGraphEdge(
  db: PrismaClientLike,
  fromType: string,
  fromId: string,
  relation: "EXPOSES" | "FLOWS_DATA" | "HAS_FACT" | "REFERENCES" | "CALLED",
  toType: string,
  toId: string,
  occurredAt: Date,
  metadataJson: Prisma.InputJsonValue = {}
): Promise<void> {
  await db.graphEdge.upsert({
    where: {
      fromType_fromId_relation_toType_toId: {
        fromType,
        fromId,
        relation,
        toType,
        toId,
      },
    },
    create: {
      fromType,
      fromId,
      relation,
      toType,
      toId,
      weight: 1,
      metadataJson,
      firstSeenAt: occurredAt,
      lastSeenAt: occurredAt,
    },
    update: {
      weight: { increment: 1 },
      lastSeenAt: occurredAt,
      metadataJson,
    },
  });
}

async function pruneFactEvidences(db: PrismaClientLike, factId: string, confirmedTraversal = false): Promise<void> {
  const evidences = await db.factEvidence.findMany({
    where: { factId, excludedAt: null, ...(confirmedTraversal ? { attackImpact: { not: null } } : {}) },
    orderBy: { occurredAt: "desc" },
    select: { id: true, matchedCount: true },
  });

  if (evidences.length <= RECENT_EVIDENCE_KEEP_COUNT) {
    return;
  }

  const keepIds = new Set<string>(
    evidences.slice(0, RECENT_EVIDENCE_KEEP_COUNT).map((item) => item.id)
  );

  let peak = evidences[0];
  for (const item of evidences) {
    if (item.matchedCount > peak.matchedCount) {
      peak = item;
    }
  }
  if (peak) {
    keepIds.add(peak.id);
  }

  const idsToDelete = evidences.filter((item) => !keepIds.has(item.id)).map((item) => item.id);
  if (idsToDelete.length > 0) {
    await db.factEvidence.deleteMany({
      where: { id: { in: idsToDelete } },
    });
    for (const deletedId of idsToDelete) {
      ephemeralVault.delete(deletedId);
    }
  }
}

export interface UpsertRiskFactInput {
  asset: {
    id: string;
    exposure: string;
    environment: string;
    inventoryExcluded?: boolean;
  };
  endpoint: {
    id: string;
    normalizedPath: string;
    isShadow: boolean;
  };
  rule: {
    id: string;
    code: string;
    name: string;
    severity: string;
    inTheWild: boolean;
    mode: string;
  };
  method: string;
  eventAuthType: string;
  affectedRecords: number;
  occurredAt: Date;
  severityOverride?: string;
  titleOverride?: string;
}

export interface UpsertRiskFactResult {
  fact: { id: string; status: string; severity?: string; excludedAt?: Date | null } | null;
  created: boolean;
  reopened: boolean;
  skipped: boolean;
}

export interface IngestStore {
  saveEncryptedRawEvidence?(evidenceId: string, raw: EphemeralRawPayload, ttlDays?: number): Promise<void>;
  upsertRiskFact?(input: UpsertRiskFactInput): Promise<UpsertRiskFactResult>;
}

export class PrismaIngestStore implements IngestStore {
  private readonly db: PrismaClientLike;

  constructor(db: PrismaClientLike = prisma) {
    this.db = db;
  }

  async saveEncryptedRawEvidence(evidenceId: string, raw: EphemeralRawPayload, ttlDays?: number): Promise<void> {
    if (typeof (this.db as Partial<PrismaClient>).evidenceVault?.upsert !== "function") {
      return;
    }
    await storePersistentRawEvidence(evidenceId, raw, this.db, ttlDays);
  }

  async upsertRiskFact(input: UpsertRiskFactInput): Promise<UpsertRiskFactResult> {
    const { asset, endpoint, rule, method, eventAuthType, affectedRecords, occurredAt } = input;
    const isObserveMode = rule.mode === "observe";
    const defaultTitle = `${rule.name} (${method} ${endpoint.normalizedPath})`;
    const incomingSeverity = input.severityOverride ?? rule.severity;
    const incomingTitle = input.titleOverride ?? defaultTitle;

    const existingFact = await this.db.riskFact.findUnique({
      where: {
        assetId_endpointId_ruleId: {
          assetId: asset.id,
          endpointId: endpoint.id,
          ruleId: rule.id,
        },
      },
    });

    if (existingFact) {
      if (existingFact.excludedAt != null || existingFact.status === "false_positive") {
        return { fact: null, created: false, reopened: false, skipped: true };
      }

      if (asset.inventoryExcluded) {
        await this.db.riskFact.update({
          where: { id: existingFact.id },
          data: {
            excludedAt: occurredAt,
            excludedReason: "asset_inventory_excluded",
          },
        });
        return { fact: null, created: false, reopened: false, skipped: true };
      }

      const nextOccurrenceCount = existingFact.occurrenceCount + 1;
      const nextMaxAffectedRecords = Math.max(
        existingFact.maxAffectedRecords,
        affectedRecords
      );

      let nextStatus = existingFact.status;
      let nextReopenCount = existingFact.reopenCount;
      let reopened = false;
      if (existingFact.status === "observing") {
        nextStatus = isObserveMode ? "observing" : "open";
      } else if (existingFact.status === "fixed") {
        if (isObserveMode) {
          nextStatus = "observing";
        } else {
          nextStatus = "reopened";
          nextReopenCount = existingFact.reopenCount + 1;
          reopened = true;
        }
      }

      const preserveHigherExisting =
        input.severityOverride !== undefined &&
        (SEVERITY_RANK[existingFact.severity] ?? 0) > (SEVERITY_RANK[incomingSeverity] ?? 0);
      const effectiveSeverity = preserveHigherExisting ? existingFact.severity : incomingSeverity;
      const effectiveTitle = preserveHigherExisting ? existingFact.title : incomingTitle;

      const priorityScore = computePriorityScore({
        severity: effectiveSeverity,
        exposure: asset.exposure,
        environment: asset.environment,
        authType: eventAuthType,
        isShadow: endpoint.isShadow,
        inTheWild: rule.inTheWild,
        maxAffectedRecords: nextMaxAffectedRecords,
        occurrenceCount: nextOccurrenceCount,
        reopenCount: nextReopenCount,
      });

      const fact = await this.db.riskFact.update({
        where: { id: existingFact.id },
        data: {
          ...(effectiveTitle !== existingFact.title ? { title: effectiveTitle } : {}),
          severity: effectiveSeverity,
          priorityScore,
          status: nextStatus,
          occurrenceCount: nextOccurrenceCount,
          maxAffectedRecords: nextMaxAffectedRecords,
          reopenCount: nextReopenCount,
          ...(existingFact.occurrenceCount === 0 ? { firstSeenAt: occurredAt } : {}),
          lastSeenAt: existingFact.occurrenceCount === 0 ? occurredAt : maxDate(existingFact.lastSeenAt, occurredAt),
        },
      });
      return { fact, created: false, reopened, skipped: false };
    }

    if (asset.inventoryExcluded) {
      return { fact: null, created: false, reopened: false, skipped: true };
    }

    const priorityScore = computePriorityScore({
      severity: incomingSeverity,
      exposure: asset.exposure,
      environment: asset.environment,
      authType: eventAuthType,
      isShadow: endpoint.isShadow,
      inTheWild: rule.inTheWild,
      maxAffectedRecords: affectedRecords,
      occurrenceCount: 1,
      reopenCount: 0,
    });

    const fact = await this.db.riskFact.create({
      data: {
        assetId: asset.id,
        endpointId: endpoint.id,
        ruleId: rule.id,
        title: incomingTitle,
        severity: incomingSeverity,
        priorityScore,
        status: isObserveMode ? "observing" : "open",
        occurrenceCount: 1,
        maxAffectedRecords: affectedRecords,
        reopenCount: 0,
        firstSeenAt: occurredAt,
        lastSeenAt: occurredAt,
      },
    });
    return { fact, created: true, reopened: false, skipped: false };
  }
}

export interface IngestOptions {
  liveTraffic?: boolean;
  agentId?: string | null;
  sniffTraffic?: boolean;
  metadataOnly?: boolean;
  attackAuditTrusted?: boolean;
  db?: PrismaClientLike;
  store?: IngestStore;
  windowStore?: SlidingWindowStore;
  nowMs?: number;
}

export interface IngestBatchResult {
  processedEvents: number;
  assetsUpserted: number;
  endpointsUpserted: number;
  sensitiveFieldsUpserted: number;
  factsTriggered: number;
  factsCreated: number;
  factsReopened: number;
  evidencesCreated: number;
  edgesUpserted: number;
  skippedByWhitelist: number;
}

export async function ingestEvents(
  events: IngestEvent[],
  options: IngestOptions = {}
): Promise<IngestBatchResult> {
  const db = options.db ?? prisma;
  const store: IngestStore = options.store ?? new PrismaIngestStore(db);
  const windowStore = options.windowStore ?? defaultWindowStore;
  const agentId = options.agentId ?? null;

  const result: IngestBatchResult = {
    processedEvents: 0,
    assetsUpserted: 0,
    endpointsUpserted: 0,
    sensitiveFieldsUpserted: 0,
    factsTriggered: 0,
    factsCreated: 0,
    factsReopened: 0,
    evidencesCreated: 0,
    edgesUpserted: 0,
    skippedByWhitelist: 0,
  };

  if (events.length === 0) {
    return result;
  }

  // Load existing rules and ensure any missing built-in rules exist (respecting disabled rules)
  const ruleMap = new Map<string, Awaited<ReturnType<typeof db.riskRule.findMany>>[number]>();
  if (!options.metadataOnly) {
    const existingRules = await db.riskRule.findMany();
    for (const rule of existingRules) ruleMap.set(rule.code, rule);

    for (const def of BUILTIN_RULE_DEFAULTS) {
      if (!ruleMap.has(def.code)) {
        const created = await db.riskRule.upsert({
          where: { code: def.code },
          update: {},
          create: {
            code: def.code,
            name: def.name,
            description: def.description,
            category: def.category,
            severity: def.severity,
            owaspApiTag: def.owaspApiTag,
            cveId: null,
            inTheWild: def.inTheWild,
            enabled: true,
            isBuiltin: true,
            ruleVersion: BUILTIN_RULE_VERSION,
            mode: "enforce",
            ruleConfigJson: {},
            remediation: def.remediation,
          },
        });
        ruleMap.set(created.code, created);
      }
    }
  }

  const whitelists = options.metadataOnly ? [] : (await db.ingestWhitelist.findMany({
    where: { status: "active" },
  })) as WhitelistRecord[];
  const nowMs = options.nowMs ?? Date.now();

  for (const event of events) {
    const occurredAt = new Date(event.occurredAt);
    const occurredAtMs = Number.isNaN(occurredAt.getTime()) ? Date.now() : occurredAt.getTime();
    const safeOccurredAt = Number.isNaN(occurredAt.getTime()) ? new Date(occurredAtMs) : occurredAt;

    result.processedEvents += 1;
    const authority = parseAssetAuthority(event.host);
    if (!authority) continue;
    const { host, port: observedPort } = authority;
    const method = event.method.trim().toUpperCase();
    const normalizedPath = event.normalizedPath?.trim()
      ? event.normalizedPath.trim()
      : normalizePath(event.rawPath);
    // These two routes are protected by the application's management signature guard.
    const reviewedManagementRoute = host === "tbtparent.me" && observedPort === 0 &&
      method === "GET" && event.rawPath === normalizedPath &&
      (normalizedPath === MANAGEMENT_MONITOR_PATH || normalizedPath === MANAGEMENT_SCHEDULER_PATH);
    const signedManagement = reviewedManagementRoute && event.statusCode === 200 &&
      MANAGEMENT_SIGNING_HEADERS.every((header) =>
        event.maskedRequest?.headerKeys.some((key) => key.toLowerCase() === header)
      );
    const reviewedRoute = observedPort === 0 && (event.rawPath === normalizedPath ||
      (normalizedPath === "/projects/{id}" && normalizePath(event.rawPath) === normalizedPath))
      ? `${host} ${method} ${normalizedPath}`
      : "";
    // The preview bundle handler validates the signed URL before serving any resource.
    const signedPreview = host === "tbtparent.me" && observedPort === 0 && method === "GET" &&
      event.statusCode === 200 && PREVIEW_BUNDLE_PATH.test(event.rawPath);
    let eventAuthType: ObservedAuthType = event.authType || "none";
    if (signedManagement) eventAuthType = "management_signature";
    else if (signedPreview) eventAuthType = "signed_link";

    let findings = event.findings ?? [];
    const raw = event.ephemeralRaw;
    // Older agents can report digits from a trace ID. Require the original, complete header.
    if (raw?.requestHeaders && !raw.truncated && findings.some(f => f.direction === "header" && f.dataType === "cn_phone")) {
      const headers = Object.entries(raw.requestHeaders);
      findings = findings.filter(f => {
        if (f.direction !== "header" || f.dataType !== "cn_phone" || f.matchedCount !== 1) return true;
        const matching = headers.filter(([key]) => f.jsonPath === "$.header." + key.toLowerCase());
        return matching.length !== 1 || !isTraceIdentifier(matching[0][0].toLowerCase(), matching[0][1]);
      });
    }
    if (raw?.queryString && raw.requestHeaders && isMirroredCacheBuster(event.host,
      new URLSearchParams(raw.queryString).getAll("_cb"),
      Object.entries(raw.requestHeaders).filter(([key]) => key.toLowerCase() === "origin").map(([, value]) => value))) {
      findings = findings.filter(f => f.dataType !== "bank_card" || f.matchedCount !== 1 ||
        !((f.direction === "query" && f.jsonPath === "$.query._cb") ||
          (f.direction === "header" && f.jsonPath === "$.header.origin")));
    }
    if (signedManagement) findings = filterSignedManagementFindings(event, findings);
    if (observedPort === 0 && event.rawPath === normalizedPath && isReviewedPasswordPolicyResponse(
      host, method, normalizedPath, event.statusCode, raw?.responseBody || raw?.responseSnippet || event.maskedResponseSnippet,
    )) {
      findings = findings.filter((finding) => !isPasswordPolicyFinding(finding));
    }
    const sanitizedFindings = sanitizeFindings(findings);
    const sanitizedSignals = sanitizeSecuritySignals(event.securitySignals);

    // 1. Upsert Asset
    const existingAsset = await db.asset.findUnique({ where: { host } });
    const asset = existingAsset
      ? await db.asset.update({
          where: { id: existingAsset.id },
          data: { lastSeenAt: maxDate(existingAsset.lastSeenAt, safeOccurredAt) },
        })
      : await db.asset.create({
          data: {
            host,
            status: "shadow",
            environment: "unknown",
            exposure: "unknown",
            firstSeenAt: safeOccurredAt,
            lastSeenAt: safeOccurredAt,
          },
        });
    result.assetsUpserted += 1;

    // 2. Upsert ApiEndpoint
    const existingEndpoint = await db.apiEndpoint.findUnique({
      where: {
        assetId_method_normalizedPath_observedPort: {
          assetId: asset.id,
          method,
          normalizedPath,
          observedPort,
        },
      },
    });

    const responseBytes = Math.max(0, Math.round(event.responseBytes ?? 0));
    const statusCodesJson = mergeStatusCodes(existingEndpoint?.statusCodesJson, event.statusCode);
    const signal = responseKind(event);
    const known = existingEndpoint?.responseKind;
    const response = known === "api" ? known : signal ?? known;
    const resourceKind = classify({
      method, normalizedPath, statusCodesJson, responseKind: response, businessId: existingEndpoint?.businessId,
      responseKeysJson: existingEndpoint?.responseKeysJson ?? event.responseKeys,
    });
    const endpoint = existingEndpoint
      ? await db.apiEndpoint.update({
          where: { id: existingEndpoint.id },
          data: {
            hitCount: existingEndpoint.hitCount + 1,
            avgResponseBytes: Math.round(
              (existingEndpoint.avgResponseBytes * existingEndpoint.hitCount + responseBytes) /
                (existingEndpoint.hitCount + 1)
            ),
            statusCodesJson, resourceKind, responseKind: response,
            requestKeysJson: dedupeStrings(
              existingEndpoint.requestKeysJson,
              event.requestKeys ?? []
            ) as Prisma.InputJsonValue,
            responseKeysJson: dedupeStrings(
              existingEndpoint.responseKeysJson,
              event.responseKeys ?? []
            ) as Prisma.InputJsonValue,
            authType:
              eventAuthType && eventAuthType !== "none"
                ? eventAuthType
                : existingEndpoint.authType,
            lastSeenAt: maxDate(existingEndpoint.lastSeenAt, safeOccurredAt),
          },
        })
      : await db.apiEndpoint.create({
          data: {
            assetId: asset.id,
            method,
            normalizedPath,
            observedPort,
            authType: eventAuthType,
            isShadow: !reviewedManagementRoute && !REVIEWED_SERVICE_ROUTES.has(reviewedRoute),
            hitCount: 1,
            avgResponseBytes: responseBytes,
            statusCodesJson, resourceKind, responseKind: response,
            requestKeysJson: dedupeStrings([], event.requestKeys ?? []) as Prisma.InputJsonValue,
            responseKeysJson: dedupeStrings([], event.responseKeys ?? []) as Prisma.InputJsonValue,
            firstSeenAt: safeOccurredAt,
            lastSeenAt: safeOccurredAt,
          },
        });
    result.endpointsUpserted += 1;

    // Edge: asset -> EXPOSES -> endpoint
    await upsertGraphEdge(db, "asset", asset.id, "EXPOSES", "endpoint", endpoint.id, safeOccurredAt, {
      method,
      normalizedPath,
    });
    result.edgesUpserted += 1;

    if (options.metadataOnly) continue;

    // Edge: actor -> CALLED -> endpoint
    const actorIdentifier =
      event.actorHash && event.actorHash.trim().length > 0
        ? sanitizeText(event.actorHash.trim())
        : event.sourceIp && event.sourceIp.trim().length > 0
          ? `ip:${sanitizeText(event.sourceIp.trim())}`
          : "";
    if (actorIdentifier) {
      await upsertGraphEdge(
        db,
        "actor",
        actorIdentifier,
        "CALLED",
        "endpoint",
        endpoint.id,
        safeOccurredAt,
        {
          authType: eventAuthType,
        }
      );
      result.edgesUpserted += 1;
    }

    // 3. Upsert SensitiveField & FLOWS_DATA edges
    for (const finding of sanitizedFindings) {
      const existingField = await db.sensitiveField.findUnique({
        where: {
          endpointId_direction_jsonPath_dataType: {
            endpointId: endpoint.id,
            direction: finding.direction,
            jsonPath: finding.jsonPath,
            dataType: finding.dataType,
          },
        },
      });

      const sensitiveField = existingField
        ? await db.sensitiveField.update({
            where: { id: existingField.id },
            data: {
              level: higherLevel(existingField.level, finding.level),
              maxBatchCount: Math.max(existingField.maxBatchCount, finding.matchedCount),
              hitCount: existingField.hitCount + 1,
              lastSeenAt: maxDate(existingField.lastSeenAt, safeOccurredAt),
            },
          })
        : await db.sensitiveField.create({
            data: {
              endpointId: endpoint.id,
              direction: finding.direction,
              jsonPath: finding.jsonPath,
              dataType: finding.dataType,
              level: finding.level,
              maxBatchCount: finding.matchedCount,
              hitCount: 1,
              lastSeenAt: safeOccurredAt,
            },
          });
      result.sensitiveFieldsUpserted += 1;

      await upsertGraphEdge(
        db,
        "endpoint",
        endpoint.id,
        "FLOWS_DATA",
        "sensitive_field",
        sensitiveField.id,
        safeOccurredAt,
        {
          direction: finding.direction,
          dataType: finding.dataType,
          level: sensitiveField.level,
        }
      );
      result.edgesUpserted += 1;
    }

    // 4. Evaluate built-in rules
    const plaintextHttp = options.sniffTraffic ? event.plaintextHttp : undefined;
    const ruleHits = evaluateBuiltinRules(
      { ...event, authType: eventAuthType, plaintextHttp },
      sanitizedFindings,
      sanitizedSignals,
      {
        id: endpoint.id,
        assetId: asset.id,
        normalizedPath: endpoint.normalizedPath,
        isShadow: endpoint.isShadow,
      },
      occurredAtMs,
      windowStore
    );
    if (options.liveTraffic && agentId && !asset.inventoryExcluded && asset.exposure !== "internal") {
      ruleHits.push(...await recordVisit({
        endpointId: endpoint.id, agentId, event, findings: sanitizedFindings, path: normalizedPath,
        host: observedPort ? host + ":" + observedPort : host, anonymous: eventAuthType === "none", now: nowMs,
        enabled: code => resourceKind === "api" && !!ruleMap.get(code)?.enabled,
      }));
    }
    if (options.attackAuditTrusted && event.attackRequestId && event.traversalAudit?.length &&
        !ruleHits.some((hit) => hit.code === TRAVERSAL_RULE)) {
      ruleHits.push({ code: TRAVERSAL_RULE, affectedRecords: 0, matchedFindings: [] });
    }

    const evidencePayload = sanitizeEventEvidencePayload(
      event,
      sanitizedFindings,
      sanitizedSignals
    );

    for (const hit of ruleHits) {
      const rule = ruleMap.get(hit.code);
      if (!rule || !rule.enabled || isReviewedSuccessResponse(rule.ruleConfigJson, event, hit)) {
        continue;
      }

      if (hit.code === "SHADOW_API_SENSITIVE_FLOW" && rule.severity === "high" && !rule.inTheWild &&
          !parseLocalOverride(rule.localOverrideJson)?.severity &&
          method === "GET" && event.statusCode >= 200 && event.statusCode < 300 &&
          ["bearer", "basic", "api_key"].includes(eventAuthType) && sanitizedSignals.length === 0 &&
          hit.affectedRecords < 5 && hit.matchedFindings.every(f =>
            f.direction === "response_body" && f.level === "L3" && f.dataType === "cn_phone")) {
        hit.severityOverride = "medium";
      }

      const exempted = await evaluateWhitelistExemption(
        db,
        whitelists,
        asset.id,
        endpoint.id,
        rule.code,
        hit.matchedFindings,
        sanitizedFindings,
        hit.matchedSignals ?? [],
        hit.affectedRecords,
        nowMs,
        safeOccurredAt
      );
      if (exempted) {
        result.skippedByWhitelist += 1;
        continue;
      }

      const persist = async (db: PrismaClientLike, scoped: boolean) => {
        const traversalImpact = scoped ? await recordTraversalObservation(db, event, {
          assetId: asset.id, agentId, service: `${asset.id}:${observedPort}`, method, path: normalizedPath,
          port: observedPort, occurredAt: safeOccurredAt, trustedAudit: !!options.attackAuditTrusted,
          requestHit: hit.matchedSignals?.some((signal) => signal.signalType === "path_traversal") ?? false,
        }) : null;
        if (scoped && !traversalImpact) return;
        const occurredAt = traversalImpact?.occurredAt ?? safeOccurredAt;
        const affectedRecords = scoped ? Number(traversalImpact?.reason === "file_disclosed") : hit.affectedRecords;
        const fallbackStore = scoped && !options.store ? new PrismaIngestStore(db)
          : store.upsertRiskFact ? store : new PrismaIngestStore(db);
        const upserted = await fallbackStore.upsertRiskFact!({
          asset: {
            id: asset.id,
            exposure: asset.exposure,
            environment: asset.environment,
            inventoryExcluded: asset.inventoryExcluded,
          },
          endpoint: {
            id: endpoint.id,
            normalizedPath: endpoint.normalizedPath,
            isShadow: endpoint.isShadow,
          },
          rule: {
            id: rule.id,
            code: rule.code,
            name: rule.name,
            severity: rule.severity,
            inTheWild: rule.inTheWild,
            mode: rule.mode,
          },
          method,
          eventAuthType,
          affectedRecords,
          occurredAt,
          severityOverride: hit.severityOverride,
          titleOverride: scoped ? `路径穿越已证实影响 (${method} ${normalizedPath})` : hit.titleOverride,
        });

        if (upserted.skipped || !upserted.fact) {
          return;
        }

        const fact = upserted.fact;
        result.factsTriggered += 1;
        if (upserted.created) {
          result.factsCreated += 1;
        }
        if (upserted.reopened) {
          result.factsReopened += 1;
        }

        // 5. Write FactEvidence (defense-in-depth sanitized) and retain recent 20 + peak
        const matchedDataTypes = Array.from(
          new Set([
            ...hit.matchedFindings.map((f) => f.dataType),
            ...(hit.matchedSignals ?? []).map((s) => s.signalType),
          ])
        );
        const matchedPaths = Array.from(
          new Set([
            ...hit.matchedFindings.map((f) => f.jsonPath),
            ...(hit.matchedSignals ?? []).map((s) => s.location),
          ])
        );

        const createdEvidence = await db.factEvidence.create({
          data: {
            factId: fact.id,
            occurredAt,
            agentId,
            sourceIp: event.sourceIp ? sanitizeText(event.sourceIp) : null,
            actorHash: event.actorHash ? sanitizeText(event.actorHash) : null,
            httpStatus: traversalImpact?.httpStatus ?? event.statusCode,
            authType: eventAuthType,
            matchedDataTypes,
            matchedPaths,
            matchedCount: scoped ? 1 : hit.affectedRecords,
            maskedRequestJson: hit.behavior ? { behavior: hit.behavior } : traversalImpact ? { attackOutcome: traversalImpact.reason } : hit.code === CLEARTEXT_PASSWORD_RULE.code && plaintextHttp
              ? { ...evidencePayload.maskedRequestJson, plaintextHttp }
              : evidencePayload.maskedRequestJson,
            maskedResponseSnippet: scoped || hit.behavior ? null : evidencePayload.maskedResponseSnippet,
            ...(traversalImpact ? { attackImpact: traversalImpact.reason } : {}),
          },
        });
        if (!scoped && !hit.behavior && event.ephemeralRaw && hasRawPayloadContent(event.ephemeralRaw)) {
          ephemeralVault.put(createdEvidence.id, event.ephemeralRaw);
          await store.saveEncryptedRawEvidence?.(createdEvidence.id, event.ephemeralRaw);
        }
        result.evidencesCreated += 1;

        await pruneFactEvidences(db, fact.id, scoped);

        // 6. Graph edges: endpoint -> HAS_FACT -> fact -> REFERENCES -> rule
        await upsertGraphEdge(db, "endpoint", endpoint.id, "HAS_FACT", "fact", fact.id, occurredAt, {
          ruleCode: rule.code,
          severity: fact.severity ?? hit.severityOverride ?? rule.severity,
        });
        await upsertGraphEdge(db, "fact", fact.id, "REFERENCES", "rule", rule.id, occurredAt, {
          ruleCode: rule.code,
        });
        result.edgesUpserted += 2;
      };
      if (hit.code === TRAVERSAL_RULE && !options.db) {
        await prisma.$transaction(async (tx) => {
          const lockKey = `traversal:${endpoint.id}`;
          await tx.$queryRaw`SELECT 1::int FROM pg_advisory_xact_lock(hashtextextended(${lockKey}, 0))`;
          await persist(tx, true);
        });
      } else {
        await persist(db, hit.code === TRAVERSAL_RULE);
      }
    }
  }

  return result;
}
