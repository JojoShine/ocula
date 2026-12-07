import type { IngestFinding } from "./protocol";

export const ACTIVE_FACT_STATUSES = ["open", "confirmed", "reopened"];

export const BUILTIN_RULE_VERSION = "2026.12.1";
export const DAY_MS = 24 * 60 * 60 * 1000;
export const EXPIRING_SOON_DAYS = 3;
export const ZOMBIE_UNUSED_DAYS = 30;
export const ZOMBIE_IDLE_DAYS = 90;

export const SENSITIVITY_LEVEL_RANK: Record<string, number> = {
  L1: 1,
  L2: 2,
  L3: 3,
  L4: 4,
};

export interface RuleLocalOverride {
  enabled?: boolean;
  severity?: "critical" | "high" | "medium" | "low";
  mode?: "enforce" | "observe";
  inTheWild?: boolean;
  remediation?: string;
}

export interface WhitelistBaselineSignature {
  maxLevel?: "L1" | "L2" | "L3" | "L4" | null;
  dataTypes?: string[];
  maxBatchCount?: number | null;
}

export interface WhitelistDriftCheckResult {
  drifted: boolean;
  reason: string | null;
}

export interface WhitelistHealthInput {
  status: string;
  expiresAt: Date | string | null | undefined;
  hitCount: number;
  lastHitAt: Date | string | null | undefined;
  createdAt: Date | string;
}

export interface WhitelistHealthInfo {
  effectiveStatus: string;
  isExpired: boolean;
  isExpiringSoon: boolean;
  isZombie: boolean;
  remainingDays: number | null;
}

export function isPlainObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

export function parseLocalOverride(value: unknown): RuleLocalOverride | null {
  if (!isPlainObject(value)) return null;
  const keys = Object.keys(value);
  if (keys.length === 0) return null;

  const result: RuleLocalOverride = {};
  if (typeof value.enabled === "boolean") result.enabled = value.enabled;
  if (
    value.severity === "critical" ||
    value.severity === "high" ||
    value.severity === "medium" ||
    value.severity === "low"
  ) {
    result.severity = value.severity;
  }
  if (value.mode === "enforce" || value.mode === "observe") {
    result.mode = value.mode;
  }
  if (typeof value.inTheWild === "boolean") {
    result.inTheWild = value.inTheWild;
  }
  if (typeof value.remediation === "string" && value.remediation.trim().length > 0) {
    result.remediation = value.remediation;
  }

  return Object.keys(result).length > 0 ? result : null;
}

export function hasLocalOverride(value: unknown): boolean {
  return parseLocalOverride(value) !== null;
}

export function parseBaselineSignature(value: unknown): WhitelistBaselineSignature | null {
  if (!isPlainObject(value)) return null;

  const sig: WhitelistBaselineSignature = {};
  if (
    value.maxLevel === "L1" ||
    value.maxLevel === "L2" ||
    value.maxLevel === "L3" ||
    value.maxLevel === "L4"
  ) {
    sig.maxLevel = value.maxLevel;
  }
  if (Array.isArray(value.dataTypes)) {
    const cleaned = value.dataTypes
      .filter((item): item is string => typeof item === "string" && item.trim().length > 0)
      .map((item) => item.trim());
    if (cleaned.length > 0) {
      sig.dataTypes = Array.from(new Set(cleaned));
    }
  }
  if (typeof value.maxBatchCount === "number" && Number.isFinite(value.maxBatchCount) && value.maxBatchCount >= 0) {
    sig.maxBatchCount = Math.floor(value.maxBatchCount);
  }

  if (
    sig.maxLevel === undefined &&
    sig.dataTypes === undefined &&
    sig.maxBatchCount === undefined
  ) {
    return null;
  }
  return sig;
}

export function toTimestampMs(value: Date | string | null | undefined): number | null {
  if (value == null) return null;
  if (value instanceof Date) {
    const ms = value.getTime();
    return Number.isNaN(ms) ? null : ms;
  }
  const ms = Date.parse(value);
  return Number.isNaN(ms) ? null : ms;
}

export function computeExpiresAtFromTtlDays(
  ttlDays: number | null | undefined,
  nowMs = Date.now()
): Date | null {
  if (ttlDays == null) return null;
  return new Date(nowMs + ttlDays * DAY_MS);
}

export function detectWhitelistDrift(
  baselineRaw: unknown,
  findings: IngestFinding[],
  affectedRecords: number
): WhitelistDriftCheckResult {
  const baseline = parseBaselineSignature(baselineRaw);
  if (!baseline) {
    return { drifted: false, reason: null };
  }

  const reasons: string[] = [];

  // 1. Sensitivity level escalation (e.g., baseline L3 -> event L4)
  if (baseline.maxLevel && findings.length > 0) {
    const baselineRank = SENSITIVITY_LEVEL_RANK[baseline.maxLevel] ?? 0;
    let highestLevel: string | null = null;
    let highestRank = 0;
    for (const f of findings) {
      const rank = SENSITIVITY_LEVEL_RANK[f.level] ?? 0;
      if (rank > highestRank) {
        highestRank = rank;
        highestLevel = f.level;
      }
    }
    if (highestLevel && highestRank > baselineRank) {
      reasons.push(
        `敏感等级升级：基线最高 ${baseline.maxLevel}，本次命中 ${highestLevel}`
      );
    }
  }

  // 2. New L3/L4 sensitive data types absent from baseline
  if (baseline.dataTypes && baseline.dataTypes.length > 0 && findings.length > 0) {
    const baselineSet = new Set(baseline.dataTypes);
    const unexpectedHighTypes = Array.from(
      new Set(
        findings
          .filter(
            (f) =>
              (SENSITIVITY_LEVEL_RANK[f.level] ?? 0) >= 3 &&
              !baselineSet.has(f.dataType)
          )
          .map((f) => f.dataType)
      )
    );
    if (unexpectedHighTypes.length > 0) {
      reasons.push(
        `出现基线外高敏字段类型：${unexpectedHighTypes.join("、")}`
      );
    }
  }

  // 3. Batch hit count surge >= max(10, baselineMaxBatch * 5)
  if (typeof baseline.maxBatchCount === "number") {
    const threshold = Math.max(10, baseline.maxBatchCount * 5);
    const maxFindingCount = findings.reduce(
      (max, f) => (f.matchedCount > max ? f.matchedCount : max),
      0
    );
    const observedBatch = Math.max(affectedRecords, maxFindingCount);
    if (observedBatch >= threshold) {
      reasons.push(
        `批量命中激增：基线 ${baseline.maxBatchCount} 条，本次 ${observedBatch} 条（达到熔断阈值 ${threshold}）`
      );
    }
  }

  if (reasons.length === 0) {
    return { drifted: false, reason: null };
  }

  return {
    drifted: true,
    reason: reasons.join("；"),
  };
}

export function evaluateWhitelistHealth(
  wl: WhitelistHealthInput,
  nowMs = Date.now()
): WhitelistHealthInfo {
  const expiresAtMs = toTimestampMs(wl.expiresAt);
  const createdAtMs = toTimestampMs(wl.createdAt) ?? nowMs;
  const lastHitAtMs = toTimestampMs(wl.lastHitAt);

  const isTimeExpired =
    wl.status === "active" && expiresAtMs !== null && expiresAtMs <= nowMs;
  const isExpired = wl.status === "expired" || isTimeExpired;
  const effectiveStatus = isTimeExpired ? "expired" : wl.status;

  const isExpiringSoon =
    effectiveStatus === "active" &&
    expiresAtMs !== null &&
    expiresAtMs > nowMs &&
    expiresAtMs <= nowMs + EXPIRING_SOON_DAYS * DAY_MS;

  const remainingDays =
    expiresAtMs !== null
      ? Math.max(0, Math.ceil((expiresAtMs - nowMs) / DAY_MS))
      : null;

  const unusedOver30d =
    nowMs - createdAtMs > ZOMBIE_UNUSED_DAYS * DAY_MS && wl.hitCount === 0;
  const idleOver90d =
    lastHitAtMs !== null
      ? nowMs - lastHitAtMs > ZOMBIE_IDLE_DAYS * DAY_MS
      : nowMs - createdAtMs > ZOMBIE_IDLE_DAYS * DAY_MS;

  const isZombie =
    effectiveStatus === "active" && (unusedOver30d || idleOver90d);

  return {
    effectiveStatus,
    isExpired,
    isExpiringSoon,
    isZombie,
    remainingDays,
  };
}

export function buildBaselineSignatureFromFact(input: {
  maxAffectedRecords: number;
  sensitiveFields: Array<{
    dataType: string;
    level: string;
    maxBatchCount: number;
    jsonPath: string;
  }>;
  evidences?: Array<{
    matchedDataTypes: string[];
    matchedCount: number;
  }>;
  jsonPathFilter?: string | null;
}): WhitelistBaselineSignature | null {
  const matchedFields = input.jsonPathFilter
    ? input.sensitiveFields.filter((sf) => sf.jsonPath === input.jsonPathFilter)
    : input.sensitiveFields;
  const fieldsToUse =
    matchedFields.length > 0 ? matchedFields : input.sensitiveFields;

  const dataTypeSet = new Set<string>();
  let highestLevel: "L1" | "L2" | "L3" | "L4" | null = null;
  let highestRank = 0;
  let maxBatch = Math.max(0, input.maxAffectedRecords || 0);

  for (const sf of fieldsToUse) {
    if (sf.dataType) dataTypeSet.add(sf.dataType);
    const rank = SENSITIVITY_LEVEL_RANK[sf.level] ?? 0;
    if (
      rank > highestRank &&
      (sf.level === "L1" ||
        sf.level === "L2" ||
        sf.level === "L3" ||
        sf.level === "L4")
    ) {
      highestRank = rank;
      highestLevel = sf.level;
    }
    if (sf.maxBatchCount > maxBatch) {
      maxBatch = sf.maxBatchCount;
    }
  }

  for (const ev of input.evidences ?? []) {
    for (const dt of ev.matchedDataTypes ?? []) {
      if (dt) dataTypeSet.add(dt);
    }
    if (ev.matchedCount > maxBatch) {
      maxBatch = ev.matchedCount;
    }
  }

  const dataTypes = Array.from(dataTypeSet);
  if (!highestLevel && dataTypes.length === 0 && maxBatch <= 0) {
    return null;
  }

  return {
    ...(highestLevel ? { maxLevel: highestLevel } : {}),
    ...(dataTypes.length > 0 ? { dataTypes } : {}),
    maxBatchCount: Math.max(1, maxBatch),
  };
}
