import { BULK_MIN, isBulkRule, responsePhones } from "./bulk-evidence";
import { resolveProxyRoute } from "./proxy-routes";
import { visitSource } from "./attack-trace";
import { changeField, detectorVersion, fieldConcern, signalRank } from "./field-review";
import { exchangeAssessment, requestAssessment, REQUEST_RULES, REQUEST_ATTACKS, WEAK_RULE, bindingIssuance, singleProfileRead, accessId, KEY_LABEL, keyReview, QUERY_RULE, queryAssessment, AUTH_REVIEW, PII_REVIEW, authClue, businessIdentifier, passiveReview, ambiguousNumber, observedCredentialContext, distinctResponseCount, passwordMetadata, isMetadataField, RESPONSE_RULES, responsePageReview, stackReview, reviewHit, SHADOW_FLOW, type RiskReview } from "./risk-review";
import { runtimeRules, matchThresholds } from "./runtime-rules";
import type { BehaviorRuleCode } from "./behavior-rules";
import { classify, responseKind } from "./endpoint-kind";
import { recordVisit } from "./behavior";
import { type CaptureScope, findOverlap, matchedAverage, removeFallbackHit } from "./unified-overlap";
import { parseAssetAuthority } from "./asset-host";
import type { Prisma, PrismaClient } from "@prisma/client";
import { z } from "zod";
import prisma from "./prisma";
import { TRAVERSAL_RULE } from "./attack-outcome";
import { recordRequestObservation, recordTraversalObservation } from "./attack-observations";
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
  filterLegacyCoordinateHits,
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
import { apiDocsPath, BASIC_AUTH_MASK, WEAK_PASSWORD_MASK } from "./websec";
import { reserveSamples, sampleKey, saveServerErrorSample, saveVisitPlaintextSample, type SampleCandidate } from "./endpoint-samples";
import { CLEARTEXT_PASSWORD_RULE, isCredentialSubmission } from "./credential-evidence";
import { sanitizeRequestBodyPreview } from "./request-packet";
import {
  detectWhitelistDrift,
  parseLocalOverride,
  toTimestampMs,
} from "./governance";
import {
  ACTIVE_FACT_STATUSES, PACKET_FACT_STATUSES,
  LOOPBACK_CLEARTEXT_PASSWORD_TITLE_PREFIX,
  isBenignAuthJwtResponseSecretHit,
  isHttpsTerminatedLoopbackPlaintextPassword,
  isReviewedPrototypeMockPreviewHit,
} from "./fact-eligibility";

export type PrismaClientLike = Prisma.TransactionClient;

export type BuiltinRuleCode =
  | BehaviorRuleCode
  | "SIGNED_URL_LIFETIME"
  | "SIGNED_URL_SCOPE"
  | "CLOUD_ACCESS_SECRET"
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
  | "API_DOCS_REVIEW"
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

function mergeStatusCodes(existing: unknown, statusCode: number, increment = true): Record<string, number> {
  const result: Record<string, number> = {};
  if (existing && typeof existing === "object" && !Array.isArray(existing)) {
    for (const [k, v] of Object.entries(existing as Record<string, unknown>)) {
      if (typeof v === "number" && Number.isFinite(v)) {
        result[k] = v;
      }
    }
  }
  const key = String(statusCode);
  if (increment) result[key] = (result[key] ?? 0) + 1;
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

  const clue = event.authType === "none" ? authClue(event.maskedRequest.headerKeys,event.requestKeys,event.maskedRequest.queryKeys,bodyPreview?.shape) : undefined;
  const requestPayload: Record<string, unknown> = {
    ...(clue && {authClue:clue}),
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
  review?: RiskReview;
  behavior?: Prisma.InputJsonObject;
  code: string;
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
    !config || typeof config !== "object" || !("reviewedSuccessResponses" in config) ||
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
  event: Pick<IngestEvent, "responseDistinctPhoneCount" | "responseValueHashes" | "responseBytes" | "ephemeralRaw" | "findings">,
  fields: IngestFinding[],
): number {
  const removed = event.findings.filter(f => f.direction === "response_body" && isHighSensitivity(f.level) &&
    !fields.some(field => field.jsonPath === f.jsonPath && field.dataType === f.dataType))
    .reduce((n,f)=>n+f.matchedCount,0);
  let phones = event.responseDistinctPhoneCount;
  const raw = event.ephemeralRaw;
  const body = raw?.responseBody || raw?.responseSnippet;
  if (phones === undefined && body && !raw?.truncated && Buffer.byteLength(body) >= event.responseBytes) {
    const inspected = inspectBodyText(body, "response_body", 0);
    phones = inspected.distinctPhoneCount;
  }
  const ignoredPhones = event.findings.filter(f => f.direction === "response_body" && f.dataType === "cn_phone" &&
    !fields.some(field => field.jsonPath === f.jsonPath && field.dataType === f.dataType))
    .reduce((n,f)=>n+f.matchedCount,0);
  return distinctResponseCount(fields, {responseValueHashes:event.responseValueHashes,
    responseDistinctPhoneCount:phones === undefined ? undefined : Math.max(0,phones-ignoredPhones)}, removed);
}

function evaluateSensitiveRules(
  event: Omit<IngestEvent, "authType"> & { authType: ObservedAuthType },
  findings: IngestFinding[],
  responseFindings: IngestFinding[],
  endpoint: { normalizedPath: string; isShadow: boolean },
  enabled: ReadonlyMap<string, unknown>
): RuleHit[] {
  const hits: RuleHit[] = [];
  const allHigh = responseFindings.filter(f=>isHighSensitivity(f.level));
  const ids = responseFindings.filter(f=>accessId(f.dataType));
  // An earlier false-positive decision for an ID must not hide a later Secret.
  const cloudSecrets = responseFindings.filter(f=>f.dataType==="secret_key" && f.keyEvidence!=="secret_weak" &&
    (/\.(?:aws[-_]?)?(?:access[-_]?key[-_]?secret|secret[-_]?access[-_]?key)$/i.test(f.jsonPath) ||
      ids.some(id=>id.jsonPath===f.jsonPath && f.jsonPath!=="$raw")));
  for (const [code,fields] of [
    ["SIGNED_URL_LIFETIME",responseFindings.filter(f=>f.dataType==="signed_resource_long")],
    ["SIGNED_URL_SCOPE",responseFindings.filter(f=>f.dataType==="signed_resource_scope")],
    ["CLOUD_ACCESS_SECRET",cloudSecrets],
  ] as const) {
    if (enabled.has(code) && fields.length) hits.push({code, matchedFindings:fields,
      affectedRecords:fields.reduce((sum,f)=>sum+f.matchedCount,0)});
  }
  const secrets = responseFindings.filter(f=>SECRET_DATA_TYPES.has(f.dataType) &&
    !(enabled.has("CLOUD_ACCESS_SECRET") && cloudSecrets.includes(f)));
  const independent = secrets.filter(f=>!accessId(f.dataType));
  const credentialFields = independent.length ? independent : secrets;
  const context = observedCredentialContext(event,endpoint.normalizedPath,secrets,findings);
  const assessment = context ?? keyReview(credentialFields, endpoint.normalizedPath);
  const disclosures = allHigh.filter(f=>accessId(f.dataType) ? f.jsonPath==="$raw" :
    !(assessment?.confidence==="watch" && secrets.includes(f)));
  const clue = event.authType === "none" ? authClue(event.maskedRequest.headerKeys,event.requestKeys,event.maskedRequest.queryKeys,event.maskedRequest.bodyPreview?.shape) : undefined;
  const credible = responseFindings.filter(f=>!ambiguousNumber(f.jsonPath,f.dataType));
  const responseHighFindings = credible.filter(f=>!accessId(f.dataType) && disclosures.includes(f));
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

  // 1. UNAUTH_SENSITIVE_PLAINTEXT
  const denied = [401,403].includes(event.statusCode) && responseHighFindings.some(f=>
    f.jsonPath.startsWith("$.") && (f.dataType==="china_id_card" || f.dataType==="private_key"));
  if (
    enabled.has("UNAUTH_SENSITIVE_PLAINTEXT") &&
    !isReviewedPrototypeMock &&
    (event.authType === "none" || denied) &&
    disclosures.length > 0
  ) {
    const total = disclosures.reduce((sum, f) => sum + f.matchedCount, 0);
    hits.push({
      code: "UNAUTH_SENSITIVE_PLAINTEXT",
      affectedRecords: Math.max(1, total),
      matchedFindings: disclosures,
      review: denied ? {confidence:"high", reason:"401/403 拒绝响应中仍命中身份证或私钥特征，请核查错误响应内容。"}
        : passiveReview(AUTH_REVIEW,endpoint.normalizedPath,clue),
    });
  }

  // 2. BULK_SENSITIVE_EXPORT
  const responseHighTotal = enabled.has("BULK_SENSITIVE_EXPORT") && responseHighFindings.length
    ? countBulkResponseFindings(event, responseHighFindings) : 0;
  if (responseHighTotal >= BULK_MIN) {
    hits.push({
      code: "BULK_SENSITIVE_EXPORT",
      affectedRecords: responseHighTotal,
      matchedFindings: responseHighFindings,
    });
  }

  // 3. QUERY_SENSITIVE_LEAK
  const queryFindings = findings.filter((f) => f.direction === "query");
  if (enabled.has("QUERY_SENSITIVE_LEAK") && queryFindings.length > 0) {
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
  const normalIssuance = context && isBenignAuthJwtResponseSecretHit(
    endpoint.normalizedPath, secrets.map(f => f.dataType)
  );
  if (enabled.has("SECRET_KEY_RESPONSE_LEAK") && secrets.length > 0 && !normalIssuance &&
      (independent.length || !cloudSecrets.length)) {
    hits.push({
      code: "SECRET_KEY_RESPONSE_LEAK",
      affectedRecords: Math.max(
        1,
        credentialFields.reduce((sum, f) => sum + f.matchedCount, 0)
      ),
      matchedFindings: credentialFields,
      review: assessment,
    });
  }

  // 5. SHADOW_API_SENSITIVE_FLOW
  const shadowFields = context && secrets[0].dataType==="jwt" ? disclosures : allHigh.filter(f=>!accessId(f.dataType) || f.jsonPath==="$raw");
  if (
    enabled.has("SHADOW_API_SENSITIVE_FLOW") &&
    !isReviewedPrototypeMock &&
    endpoint.isShadow &&
    shadowFields.length > 0
  ) {
    hits.push({
      code: SHADOW_FLOW,
      affectedRecords: Math.max(
        1,
        shadowFields.reduce((sum, f) => sum + f.matchedCount, 0)
      ),
      matchedFindings: shadowFields,
    });
  }

  // 6. EXCESSIVE_PII_EXPOSURE
  const pii = credible.filter(f=>!SECRET_DATA_TYPES.has(f.dataType) && !f.dataType.startsWith("signed_resource"));
  const distinctResponseTypes = new Set(pii.map(f=>f.dataType));
  if (enabled.has("EXCESSIVE_PII_EXPOSURE") && distinctResponseTypes.size >= 3) {
    hits.push({
      code: "EXCESSIVE_PII_EXPOSURE",
      affectedRecords: Math.max(
        distinctResponseTypes.size,
        pii.reduce((sum, f) => sum + f.matchedCount, 0)
      ),
      matchedFindings: pii,
      review: passiveReview(PII_REVIEW,endpoint.normalizedPath),
    });
  }
  return hits;
}

function evaluateBuiltinRules(
  event: Omit<IngestEvent, "authType"> & { authType: ObservedAuthType },
  findings: IngestFinding[],
  signals: SecuritySignal[],
  endpoint: { id: string; assetId: string; normalizedPath: string; isShadow: boolean },
  occurredAtMs: number,
  windowStore: SlidingWindowStore,
  enabled: ReadonlyMap<string, unknown>
): RuleHit[] {
  const hits: RuleHit[] = [];

  if (enabled.has(CLEARTEXT_PASSWORD_RULE.code) && event.plaintextHttp && isCredentialSubmission(event.method, endpoint.normalizedPath)) {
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
  if (findings.length) {
    hits.push(...evaluateSensitiveRules(event, findings, responseFindings, endpoint, enabled));
  }

  // 7. IDOR_TRAVERSAL_BURST
  const hasPathParam = enabled.has("IDOR_TRAVERSAL_BURST") && responseFindings.length > 0 &&
    (endpoint.normalizedPath.includes("{id}") || endpoint.normalizedPath.includes("{uuid}"));
  const idToken = hasPathParam ? event.idTokenSample?.trim() || extractPathIdTokenSample(event.rawPath) : null;

  if (idToken) {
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
  if (enabled.has("AUTOMATED_REDTEAM_BURST") && REDTEAM_PROBE_STATUSES.has(event.statusCode)) {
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

  // Group security signals before mapping them to built-in rules.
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
    // Older Agents also flag ordinary Swagger scripts and stylesheets.
    const docs = signalType === "sensitive_debug_path" ? apiDocsPath(event.rawPath) : undefined;
    if (docs === "asset") continue;
    const ruleCode = docs === "docs" ? "API_DOCS_REVIEW" : SIGNAL_TO_RULE_CODE[signalType];
    if (!ruleCode || !enabled.has(ruleCode)) continue;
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
  if (isLoginAuthPath && enabled.has("LOGIN_BRUTE_FORCE_BURST")) {
    const hasPasswordKey =
      (event.requestKeys ?? []).some((k) => !passwordMetadata(k) && LOGIN_PASSWORD_KEY_REGEX.test(k)) ||
      (event.maskedRequest?.queryKeys ?? []).some((k) => !passwordMetadata(k) && LOGIN_PASSWORD_KEY_REGEX.test(k)) ||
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

export async function pruneFactEvidences(db: PrismaClientLike, factId: string, confirmedTraversal = false): Promise<void> {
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
        (existingFact.status==="confirmed" && !input.severityOverride &&
          (SEVERITY_RANK[existingFact.severity] ?? 0) > (SEVERITY_RANK[incomingSeverity] ?? 0)) ||
        (isObserveMode && ["confirmed","open","reopened"].includes(existingFact.status)) ||
        input.severityOverride !== undefined &&
        (SEVERITY_RANK[existingFact.severity] ?? 0) > (SEVERITY_RANK[incomingSeverity] ?? 0);
      const effectiveSeverity = preserveHigherExisting ? existingFact.severity : incomingSeverity;
      const effectiveTitle = preserveHigherExisting ? existingFact.title : incomingTitle;

      const priorityScore = computePriorityScore({
        severity: effectiveSeverity,
        exposure: asset.exposure,
        environment: asset.environment,
        authType: isObserveMode ? undefined : eventAuthType,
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
      authType: isObserveMode ? undefined : eventAuthType,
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
  intelVisits?: Map<number,string>;
  passiveVisits?: Map<number,string>;
  proxyRoutes?:Parameters<typeof resolveProxyRoute>[0];
  samplePackets?:boolean;
  businessRequests?: {index:number;id:string;packet?:boolean}[];
  packetScope?:(host:string,path:string,port:number)=>boolean;
  liveTraffic?: boolean;
  unifiedSource?: string;
  captureScope?: CaptureScope;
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

  const snapshot = options.metadataOnly ? null : await runtimeRules(options.db);

  const whitelists = options.metadataOnly ? [] : (await db.ingestWhitelist.findMany({
    where: { status: "active" },
  })) as WhitelistRecord[];
  const nowMs = options.nowMs ?? Date.now();

  const candidatesForSampling=new Map<string,SampleCandidate>();
  for (const [index,input] of events.entries()) {
    const ip=agentId && (input.quality?.peerIp || input.attackTrace?.peerIp) ? visitSource(input,agentId).sourceIp : null;
    let event=ip && ip!==input.sourceIp ? {...input,sourceIp:ip,...(input.authType==="none" && {actorHash:""})} : input;
    const occurredAt = new Date(event.occurredAt);
    const occurredAtMs = Number.isNaN(occurredAt.getTime()) ? Date.now() : occurredAt.getTime();
    const safeOccurredAt = Number.isNaN(occurredAt.getTime()) ? new Date(occurredAtMs) : occurredAt;

    result.processedEvents += 1;
    const authority = parseAssetAuthority(event.host);
    if (!authority) continue;
    const { host } = authority;
    const { unifiedSource: source, captureScope: scope } = options;
    const method = event.method.trim().toUpperCase();
    const observedPath = event.normalizedPath?.trim() || normalizePath(event.rawPath);
    const route=source==="network" && !authority.port
      ? resolveProxyRoute(options.proxyRoutes??[],host,event.capturePort,observedPath,event.rawPath) : undefined;
    const normalizedPath=route?.publicPath??observedPath;
    const observedPort = !route && source === "network" && !authority.port && scope?.hosts.includes(host)
      ? scope.port : authority.port;
    // A mapping alone must never grant packet access, including after revocation or reassignment.
    if(event.packetRouteId || route){
      const allowed=route && options.packetScope?.(host,normalizedPath,observedPort) &&
        (event.packetRouteId ? route.approved && route.visit.proxyRouteId===event.packetRouteId :
          options.packetScope?.(host,observedPath,event.capturePort!));
      event={...event,hasBusiness:false,...(!allowed && {hasPacket:false,sampleReady:false,passwordCheck:undefined})};
    }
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

    // Older Agents also matched Luhn-valid department and order IDs.
    let findings = (event.findings ?? []).filter(f=> !(
      (f.dataType==="bank_card" || f.dataType==="cn_phone") &&
      (f.direction==="request_body" || f.direction==="response_body") && businessIdentifier(f.jsonPath)
    ));
    const raw = event.ephemeralRaw;
    findings = filterLegacyCoordinateHits(findings, raw);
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
    // A visible non-policy value on a monitored configuration route still warrants review.
    const policyText = raw?.responseBody || raw?.responseSnippet || event.maskedResponseSnippet;
    const unexpectedPolicy = policyText && /"password_policy"\s*:\s*"(?!basic"|strict"|standard"|\[REDACTED)[^"]+"/i.test(policyText);
    const pending:IngestFinding[]=[];
    const sanitizedFindings: IngestFinding[]=[];
    const candidates = sanitizeFindings(findings.filter(f => !isMetadataField(f) ||
      (unexpectedPolicy && isPasswordPolicyFinding(f))));
    const sanitizedSignals = sanitizeSecuritySignals(event.securitySignals);

    // The asset write serializes the endpoint counter and cross-source match.
    // Log receipts already provide a transaction. Live events need their own.
    const observe = async (db: PrismaClientLike) => {
      // IP fallback and Host can lock different assets. Serialize their
      // matching within one node, including concurrent log and network batches.
      if (scope?.fallbackIp && agentId) {
        await db.$queryRaw`SELECT 1::int FROM pg_advisory_xact_lock(hashtextextended(${agentId},0))`;
      }
      // 1. Upsert Asset
      let existingAsset = await db.asset.findUnique({ where: { host } });
      if (!existingAsset && options.unifiedSource) {
        // Several workers can see the first request for a new host at once.
        await db.asset.createMany({data:[{host,firstSeenAt:safeOccurredAt,lastSeenAt:safeOccurredAt}],skipDuplicates:true});
        existingAsset = await db.asset.findUniqueOrThrow({where:{host}});
      }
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
      const eligible = source && agentId && !asset.inventoryExcluded && asset.exposure !== "internal";
      if (eligible && existingEndpoint && source==="network" && event.trafficFingerprint) {
        const seen = await db.apiVisit.findFirst({where:{
          agentId, endpointId:existingEndpoint.id, fingerprint:event.trafficFingerprint,
          occurredAt:safeOccurredAt, observedBy:{has:"network"},
        },select:{id:true}});
        if (seen) return null;
      }
      const match = eligible
        ? await findOverlap(db, agentId, existingEndpoint?.id, event, source, host, observedPort, method, normalizedPath, scope,asset.id)
        : null;
      if (match && source !== "network") {
        await db.apiVisit.update({where:{id:match.id},data:{observedBy:{push:source},
          ...(!match.ip&&event.quality?.peerIp&&{ip:event.quality.peerIp,peerIp:event.quality.peerIp,sourceBasis:"peer"})}});
        return null;
      }
      const counted = match && match.endpointId === existingEndpoint?.id;
      if (match && !counted) await removeFallbackHit(db, match, event.statusCode);
      const statusCodesJson = mergeStatusCodes(existingEndpoint?.statusCodesJson, event.statusCode, !counted);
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
              hitCount: existingEndpoint.hitCount + (counted ? 0 : 1),
              avgResponseBytes: counted ? await matchedAverage(db, existingEndpoint, match.bytes, responseBytes) : Math.round(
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
      // 3. Upsert SensitiveField & FLOWS_DATA edges
      if (snapshot) for (const finding of candidates) {
        const concern=unexpectedPolicy && isPasswordPolicyFinding(finding) ? null : fieldConcern(finding,resourceKind,normalizedPath);
        const rank=signalRank(finding,concern);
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
                ...(safeOccurredAt >= existingField.lastSeenAt && {lastAgentId:agentId,detectorVersion}),
                signalRank: Math.max(rank,existingField.signalRank),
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
                detectorVersion,lastAgentId:agentId,signalRank:rank,
                reviewState:concern?"pending":"active",reviewReason:concern,
                level: finding.level,
                maxBatchCount: finding.matchedCount,
                hitCount: 1,
                lastSeenAt: safeOccurredAt,
              },
            });
        result.sensitiveFieldsUpserted += 1;
        if (existingField && sensitiveField.reviewState==="excluded" && rank>=2 &&
            rank>existingField.signalRank && safeOccurredAt>existingField.lastSeenAt) {
          await changeField(db,sensitiveField,{state:"pending",reason:"出现更强的独立识别信号",actor:"system"});
        }
        if (sensitiveField.reviewState==="excluded") continue;
        if (sensitiveField.reviewState==="pending") {
          pending.push(finding);
          continue;
        }
        sanitizedFindings.push(finding);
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
      let visitId:string|undefined;
      const visits = eligible ? await recordVisit({
        endpointId:endpoint.id, agentId, event, findings:sanitizedFindings, path:normalizedPath,
        host:observedPort ? host+":"+observedPort : host, anonymous:eventAuthType==="none", now:nowMs,
        enabled:code=>(resourceKind==="api" || (resourceKind==="file" && code==="BEHAVIOR_DOWNLOAD")) && !!snapshot?.rules.has(code),
        unified:{tx:db,source,match,backend:route?.visit},saved:id=>{visitId=id;},
      }) : [];
      if (!counted) {
        await upsertGraphEdge(db, "asset", asset.id, "EXPOSES", "endpoint", endpoint.id, safeOccurredAt, {
          method, normalizedPath,
        });
        result.edgesUpserted += 1;
      }
      return {asset, endpoint, resourceKind, visits, visitId};
    };
    const observed = options.unifiedSource && !options.db
      ? await prisma.$transaction(observe) : await observe(db);
    if (!observed) continue;
    const {asset,endpoint,resourceKind,visits} = observed;
    let visitId=observed.visitId;
    if(visitId && source==="network" && event.ephemeralRaw)options.intelVisits?.set(index,visitId);
    if(visitId && source==="network" && options.packetScope?.(host,normalizedPath,observedPort)) options.passiveVisits?.set(index,visitId);
    result.endpointsUpserted += 1;

    if (!snapshot) continue;
    const { rules: ruleMap, thresholds } = snapshot;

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

    // 4. Evaluate built-in rules
    const plaintextHttp = options.sniffTraffic ? event.plaintextHttp : undefined;
    // Weak candidates can provide observation-only hints, never increase a trusted hit's count.
    const hintsOnly=!sanitizedFindings.length && pending.length>0;
    const ruleHits = evaluateBuiltinRules(
      { ...event, authType: eventAuthType, plaintextHttp },
      hintsOnly?pending:sanitizedFindings,
      sanitizedSignals,
      {
        id: endpoint.id,
        assetId: asset.id,
        normalizedPath: endpoint.normalizedPath,
        isShadow: endpoint.isShadow,
      },
      occurredAtMs,
      windowStore,
      ruleMap
    );
    ruleHits.push(...matchThresholds(thresholds, sanitizedFindings));
    ruleHits.push(...visits);
    if (!options.unifiedSource && options.liveTraffic && agentId && !asset.inventoryExcluded && asset.exposure !== "internal") {
      ruleHits.push(...await recordVisit({
        saved:id=>{visitId=id;},
        endpointId: endpoint.id, agentId, event, findings: sanitizedFindings, path: normalizedPath,
        host: observedPort ? host + ":" + observedPort : host, anonymous: eventAuthType === "none", now: nowMs,
        enabled: code => (resourceKind==="api" || (resourceKind==="file" && code==="BEHAVIOR_DOWNLOAD")) && ruleMap.has(code),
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

    const eligibleHits: RuleHit[] = [];
    const profile = !pending.length && singleProfileRead(event,sanitizedFindings);
    for (const hit of ruleHits) {
      const rule = ruleMap.get(hit.code);
      if (!rule || isReviewedSuccessResponse(rule.ruleConfigJson, event, hit)) {
        continue;
      }
      const binding = hit.code==="SECRET_KEY_RESPONSE_LEAK" && hit.review?.confidence==="watch" &&
        bindingIssuance(event,hit.matchedFindings);
      if ((binding || (profile && (hit.code===SHADOW_FLOW || hit.code===PII_REVIEW))) && !rule.inTheWild) {
        const override = parseLocalOverride(rule.localOverrideJson);
        if (!override?.severity && !override?.mode && !override?.inTheWild) continue;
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

      const signal = sanitizedSignals[0];
      if (hit.code === "CMD_INJECTION_OR_SSRF" && method === "GET" &&
          event.rawPath === normalizedPath && normalizedPath === "/_next/image" &&
          event.statusCode === 400 && event.maskedResponseSnippet?.trim() === '"url" parameter is not allowed' &&
          sanitizedSignals.length === 1 && signal.signalType === "cmd_injection_or_ssrf" &&
          signal.direction === "query" && signal.location === "$.query.url" &&
          /^https?:\/\/169\.254\.169\.254(?:\/|$)/i.test(signal.sampleSnippet)) {
        await recordRequestObservation(db, event, {
          assetId: asset.id, agentId, service: `${asset.id}:${observedPort}`, method, path: normalizedPath,
          port: observedPort, occurredAt: safeOccurredAt,
        },hit.code);
        continue;
      }

      // Keep the field inventory and visit. Only skip this reviewed shadow-flow finding.
      const field = hit.matchedFindings[0];
      if (hit.code === "SHADOW_API_SENSITIVE_FLOW" && rule.severity === "high" && !rule.inTheWild &&
          !parseLocalOverride(rule.localOverrideJson)?.severity && sanitizedSignals.length === 0 &&
          host === "tbtparent.me" && observedPort === 0 && method === "POST" &&
          event.rawPath === observedPath && observedPath === "/task-sprite/sync" &&
          event.statusCode === 200 && eventAuthType === "bearer" && !event.responseValuesIncomplete &&
          event.maskedRequest.headerKeys.some(key => key.toLowerCase() === "authorization") &&
          hit.affectedRecords <= 2 && hit.matchedFindings.length === 1 && field.direction === "response_body" &&
          field.level === "L3" && field.dataType === "cn_phone" && field.jsonPath === "$.changes[*].task.description") {
        continue;
      }

      eligibleHits.push(hit);
    }

    // Keep independent query, attack and custom rules. Group related response
    // evidence only after applying per-rule exemptions and operator overrides.
    const responses = eligibleHits.filter(h=>RESPONSE_RULES.includes(h.code)).sort((a,b)=>{
      const ra=ruleMap.get(a.code)!, rb=ruleMap.get(b.code)!;
      const rank = (code:string, severity:string, mode:string) =>
        code===SHADOW_FLOW ? -1 : mode==="observe" ? 0 : SEVERITY_RANK[severity] ?? 0;
      return rank(b.code,rb.severity,b.review?.confidence==="watch" ? "observe" : rb.mode)-rank(a.code,ra.severity,a.review?.confidence==="watch" ? "observe" : ra.mode) ||
        RESPONSE_RULES.indexOf(a.code)-RESPONSE_RULES.indexOf(b.code);
    });
    let primary: string | undefined;
    for (const hit of [...responses,...eligibleHits.filter(h=>!RESPONSE_RULES.includes(h.code))]) {
      const rule = ruleMap.get(hit.code)!;
      const override = parseLocalOverride(rule.localOverrideJson);
      const automatic = !rule.inTheWild && !override?.severity && !override?.mode;
      const query = automatic && hit.code===QUERY_RULE
        ? queryAssessment(hit.matchedFindings.map(f=>f.dataType)) : undefined;
      if (query) {
        hit.severityOverride=query.severity;
        hit.titleOverride=query.title+" ("+method+" "+normalizedPath+")";
      }
      const shadow = hit.code === SHADOW_FLOW;
      const linked = responses.includes(hit) && automatic ? primary : undefined;
      let review = hit.review ?? reviewHit(hit.code,hit.matchedFindings);
      if (linked) {
        review = {confidence:"watch",reason:"该请求已由更具体的响应风险覆盖，保留关联证据。",relatedRules:[linked]};
      } else if (review && responses.includes(hit)) {
        const related = responses.filter(h=>h!==hit).map(h=>h.code);
        if (related.length) review.relatedRules = related;
      }
      if (shadow && automatic) {
        hit.severityOverride = hit.matchedFindings.some(f=>f.dataType==="china_id_card") ? "medium" : "low";
        hit.titleOverride = `待核实的影子接口数据流 (${method} ${normalizedPath})`;
      }
      const ambiguous = hit.code === "UNAUTH_SENSITIVE_PLAINTEXT" && hit.matchedFindings.every(f=>ambiguousNumber(f.jsonPath,f.dataType));
      if (automatic && ambiguous) {
        hit.severityOverride = "medium";
        review = {confidence:"watch",reason:"未观察到常规凭据，仅匹配到无字段上下文的数字，需复核响应。"};
      }
      if (hit.code===AUTH_REVIEW || hit.code===PII_REVIEW) {
        if (automatic) hit.severityOverride = hit.review?.confidence==="high" ? "high" : hit.matchedFindings.some(f=>f.level==="L4") ? "medium":"low";
        const label=hit.review?.confidence==="high" ? "拒绝响应仍命中高敏字段" : hit.code===AUTH_REVIEW ? "敏感字段返回，鉴权待核实" : "多类个人信息返回，用途待核实";
        hit.titleOverride = label+" ("+method+" "+normalizedPath+")";
      } else if (automatic && hit.review?.keyEvidence) {
        const kind = hit.review.keyEvidence;
        hit.severityOverride = hit.review.confidence==="watch" ? "low" :
          kind==="pem_parsed" ? rule.severity : kind==="secret_possible" ? "medium" : "high";
        hit.titleOverride = KEY_LABEL[kind]+" ("+method+" "+normalizedPath+")";
      } else if (automatic && hit.review) {
        hit.severityOverride = "low";
        hit.titleOverride = (hit.matchedFindings.every(f=>accessId(f.dataType)) ? "云访问密钥 ID 待核实" : "凭证使用场景待核实") + ` (${method} ${normalizedPath})`;
      }
      if (hit.code==="STACK_TRACE_LEAK") review=stackReview(event);
      const page = rule.isBuiltin && !override?.mode && !override?.severity && !override?.inTheWild && hit.matchedSignals?.length
        ? responsePageReview(hit.code,event) : undefined;
      if (page) {
        review = {confidence:"watch",reason:page.reason};
        hit.severityOverride = "low";
        hit.titleOverride = `${page.title} (${method} ${normalizedPath})`;
      }
      const attempt = rule.isBuiltin && REQUEST_RULES.includes(hit.code) && hit.matchedSignals?.length
        ? requestAssessment(hit.code,event.statusCode,event.maskedResponseSnippet) : undefined;
      const watchAttempt = attempt?.review.confidence==="watch" && !override;
      if (attempt && !page) {
        review=attempt.review;
        hit.titleOverride=attempt.title+` (${method} ${normalizedPath})`;
        if (watchAttempt) hit.severityOverride="low";
      }
      if (rule.isBuiltin && !page && hit.matchedSignals?.length) {
        const exchange=exchangeAssessment(hit.code,sanitizedSignals);
        if (exchange) {
          review=exchange;
          if (hit.code==="XSS_REFLECTED_CONFIRMED") hit.titleOverride=`疑似脚本回显，需复核执行上下文 (${method} ${normalizedPath})`;
        }
      }
      const pendingOnly=hintsOnly && hit.matchedFindings.length>0 && !hit.matchedSignals?.length;
      if(pendingOnly){
        review={confidence:"watch",reason:"字段识别依据不足，请先在资产详情复核。"};
        hit.severityOverride="low";
      }
      const observeOnly = watchAttempt || !!page || pendingOnly || (automatic && (query?.review.confidence==="watch" || shadow || ambiguous || hit.review?.confidence==="watch")) || !!linked;
      const persist = async (db: PrismaClientLike, scoped: boolean) => {
        const traversalImpact = scoped ? await recordTraversalObservation(db, event, {
          visitId,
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
            mode: observeOnly ? "observe" : rule.mode,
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
        if (!primary && responses.includes(hit) && ["open","confirmed","reopened"].includes(fact.status)) {
          primary = hit.code;
        }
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

        const phoneStats = isBulkRule(hit.code) ? responsePhones(event,hit.matchedFindings) : undefined;
        const artifactSha256 = hit.code==="SECRET_KEY_RESPONSE_LEAK"
          ? hit.matchedFindings.find(f=>f.dataType==="private_key" && f.jsonPath==="$raw" && f.artifactSha256)?.artifactSha256
          : undefined;
        const hasDirectRaw = !hit.behavior && !scoped && Boolean(event.ephemeralRaw && hasRawPayloadContent(event.ephemeralRaw));
        const requestPacket=event.hasPacket && options.packetScope?.(host,normalizedPath,observedPort);
        const requestBusiness = !hasDirectRaw && options.businessRequests && options.businessRequests.length < 100 &&
          options.unifiedSource==="network" &&
          (requestPacket ? PACKET_FACT_STATUSES.includes(fact.status) && (!hit.behavior || !!visitId) :
            event.hasBusiness && !hit.behavior && !scoped && !observeOnly && rule.mode!=="observe" && ACTIVE_FACT_STATUSES.includes(fact.status));
        const createdEvidence = await db.factEvidence.create({
          data: {
            factId: fact.id,
            visitId,
            occurredAt,
            agentId,
            sourceIp: event.sourceIp ? sanitizeText(event.sourceIp) : null,
            actorHash: event.actorHash ? sanitizeText(event.actorHash) : null,
            httpStatus: traversalImpact?.httpStatus ?? event.statusCode,
            authType: eventAuthType,
            matchedDataTypes,
            matchedPaths,
            matchedCount: scoped ? 1 : hit.affectedRecords,
            maskedRequestJson: {
              ...(phoneStats && {phoneStats}),
              ...(hit.behavior ? {behavior:hit.behavior} : traversalImpact ? {attackOutcome:traversalImpact.reason} : {
                ...evidencePayload.maskedRequestJson,
                ...(source==="network" && event.hasPacket && event.passwordCheck && {passwordCheck:event.passwordCheck}),
                fieldRefs: hit.matchedFindings.map(({dataType,direction,jsonPath})=>({dataType,direction,jsonPath})),
                ...(artifactSha256 && {artifactSha256}),
                ...(hit.code === CLEARTEXT_PASSWORD_RULE.code && plaintextHttp ? { plaintextHttp } : review && { riskReview: review }),
              }),
              ...(requestBusiness && { businessPendingUntil: Date.now() + 60000, ...(requestPacket && {packetPending:true}) }),
            },
            maskedResponseSnippet: scoped || hit.behavior ? null : evidencePayload.maskedResponseSnippet,
            ...(traversalImpact ? { attackImpact: traversalImpact.reason } : {}),
          },
        });
        if (requestBusiness) options.businessRequests?.push({index,id:createdEvidence.id,...(requestPacket&&{packet:true})});
        if (traversalImpact) {
          await db.attackObservation.update({where:{id:traversalImpact.id},data:{evidenceId:createdEvidence.id}});
        } else if ((REQUEST_ATTACKS.includes(hit.code) || (hit.code===WEAK_RULE && attempt?.review.confidence==="watch"))
                   && hit.matchedSignals?.length && db.attackObservation) {
          await recordRequestObservation(db,event,{
            assetId:asset.id,agentId,service:`${asset.id}:${observedPort}`,method,path:normalizedPath,
            port:observedPort,occurredAt:safeOccurredAt,
          },hit.code,createdEvidence.id);
        }
        if (hasDirectRaw && event.ephemeralRaw) {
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

    // Persist full verbatim HTTP 5xx & API asset visit plaintext payloads directly.
    let savedFullRaw = false;
    if (!options.db && visitId && agentId && source !== "logs" &&
      event.ephemeralRaw && hasRawPayloadContent(event.ephemeralRaw) &&
      !asset.inventoryExcluded) {
      const samplePayload = {
        visitId,
        agentId,
        endpointId: endpoint.id,
        host,
        occurredAt: safeOccurredAt,
        authType: eventAuthType,
        httpStatus: event.statusCode,
        passwordCheck: event.passwordCheck,
        raw: event.ephemeralRaw,
      };
      if (event.statusCode >= 500 && event.statusCode <= 599) {
        try {
          await saveServerErrorSample(prisma, samplePayload);
          savedFullRaw = true;
        } catch {
          console.warn("[ocula] 5xx full error sample save failed");
        }
      } else if (resourceKind === "api") {
        try {
          await saveVisitPlaintextSample(prisma, samplePayload);
          savedFullRaw = true;
        } catch {
          console.warn("[ocula] API visit plaintext sample save failed");
        }
      }
    }

    // Risk receipts take precedence over both ordinary sampling windows.
    const bucket=sampleKey(endpoint.id,event.statusCode);
    if(!savedFullRaw && options.samplePackets && options.businessRequests && visitId && !candidatesForSampling.has(bucket) &&
      source==="network" && agentId && event.hasPacket && event.sampleReady && resourceKind==="api" &&
      !options.businessRequests.some(r=>r.index===index && r.packet) &&
      !asset.inventoryExcluded && asset.exposure!=="internal" &&
      options.packetScope?.(host,normalizedPath,observedPort)){
      candidatesForSampling.set(bucket,{index,visitId,agentId,endpointId:endpoint.id,occurredAt:safeOccurredAt,
        authType:eventAuthType,httpStatus:event.statusCode,passwordCheck:event.passwordCheck});
    }
  }

  if(candidatesForSampling.size && options.businessRequests && options.businessRequests.length<100){
    try{
      const samples=await reserveSamples(prisma,[...candidatesForSampling.values()],100-options.businessRequests.length);
      options.businessRequests.push(...samples);
    }catch{
      // A failed sample transaction must not replay an accepted visit.
      console.warn("[ocula] endpoint sample reservation failed");
    }
  }
  return result;
}
