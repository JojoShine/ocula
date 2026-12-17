import type { Prisma } from "@prisma/client";
import { z } from "zod";
import { BUILTIN_RISK_RULES, BUILTIN_RULE_VERSION } from "../../prisma/seed";
import { FIELD_THRESHOLD, fieldTypes } from "./field-threshold";
import prisma from "./prisma";
import { DirectionSchema, type IngestFinding } from "./protocol";

export const thresholdSchema = z.object({
  direction: DirectionSchema,
  dataType: z.enum(fieldTypes),
  minCount: z.number().int().min(1).max(1_000_000),
}).strict();

const defaults = BUILTIN_RISK_RULES.filter(rule => !rule.code.startsWith("ACTIVE_"));
const codes = defaults.map(rule => rule.code);
const select = {
  id: true, code: true, name: true, enabled: true, severity: true, mode: true, inTheWild: true,
  isBuiltin: true, category: true, localOverrideJson: true, ruleConfigJson: true,
} satisfies Prisma.RiskRuleSelect;
type Rule = Prisma.RiskRuleGetPayload<{select: typeof select}>;
type Threshold = { code: string; minCount: number };

export async function readRuntimeRules(db: Prisma.TransactionClient) {
  const rows = await db.riskRule.findMany({
    where: { enabled: true, OR: [
      { code: { in: codes } },
      { isBuiltin: false, category: FIELD_THRESHOLD, OR: [{sourceId:null}, {source:{enabled:true}}] },
    ] },
    select,
  });
  const rules = new Map<string, Rule>();
  const thresholds = new Map<string, Threshold[]>();
  for (const row of rows) {
    if (!row.enabled) continue;
    if (!row.isBuiltin && row.category === FIELD_THRESHOLD) {
      const config = thresholdSchema.safeParse(row.ruleConfigJson);
      if (!config.success) continue;
      const { direction, dataType, minCount } = config.data;
      const key = direction + ":" + dataType;
      const group = thresholds.get(key) ?? [];
      group.push({ code: row.code, minCount });
      thresholds.set(key, group);
    } else if (!codes.includes(row.code)) continue;
    rules.set(row.code, row);
  }

  // Restore missing defaults without re-enabling disabled rules or loading their payloads.
  const missing = defaults.filter(rule => !rules.has(rule.code));
  if (missing.length) {
    const disabled = await db.riskRule.findMany({
      where: { enabled: false, code: { in: missing.map(rule => rule.code) } }, select: { code: true },
    });
    for (const rule of missing) {
      if (disabled.some(row => row.code === rule.code)) continue;
      const row = await db.riskRule.upsert({
        where: { code: rule.code }, update: {}, select,
        create: { ...rule, mode: rule.mode ?? "enforce", ruleVersion: BUILTIN_RULE_VERSION },
      });
      if (row.enabled) rules.set(row.code, row);
    }
  }
  for (const group of thresholds.values()) group.sort((a, b) => a.minCount - b.minCount);
  return { rules, thresholds };
}

export function matchThresholds(index: Map<string, Threshold[]>, findings: IngestFinding[]) {
  const hits: { code: string; affectedRecords: number; matchedFindings: IngestFinding[] }[] = [];
  if (!index.size || !findings.length) return hits;
  const groups = new Map<string, IngestFinding[]>();
  for (const finding of findings) {
    const key = finding.direction + ":" + finding.dataType;
    if (!index.has(key)) continue;
    const group = groups.get(key) ?? [];
    group.push(finding);
    groups.set(key, group);
  }
  for (const [key, matchedFindings] of groups) {
    const affectedRecords = matchedFindings.reduce((n, f) => n + f.matchedCount, 0);
    for (const { code, minCount } of index.get(key)!) {
      if (affectedRecords < minCount) break;
      hits.push({ code, affectedRecords, matchedFindings });
    }
  }
  return hits;
}

// Keep one snapshot per worker. Concurrent batches share the same pending read.
export function cacheByRevision<T>(load: () => Promise<T>) {
  let current: { revision: bigint; pending: Promise<T> } | undefined;
  return (revision: bigint) => {
    if (current?.revision === revision) return current.pending;
    const pending = load().catch(error => {
      if (current?.pending === pending) current = undefined;
      throw error;
    });
    current = { revision, pending };
    return pending;
  };
}

const cached = cacheByRevision(() => readRuntimeRules(prisma));

export async function runtimeRules(db?: Prisma.TransactionClient) {
  // A caller's transaction may contain uncommitted changes. Never share that view.
  if (db) return readRuntimeRules(db);
  const { revision } = await prisma.ruleRevision.findUniqueOrThrow({ where: { id: 1 } });
  return cached(revision);
}
