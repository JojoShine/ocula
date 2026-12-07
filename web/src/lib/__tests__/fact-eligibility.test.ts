import { readFileSync } from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import type { PrismaClient } from "@prisma/client";
import type { IngestEvent } from "../protocol";
import {
  ELIGIBLE_FACT_WHERE,
  buildFactListWhere,
  isBenignAuthJwtResponseSecretHit,
  isFactEligible,
} from "../fact-eligibility";
import { SlidingWindowStore, ingestEvents } from "../ingest";

type Row = Record<string, unknown>;

function createMockDb() {
  let seq = 0;
  const id = (p: string) => `${p}_${++seq}`;
  const store = {
    assets: [] as Row[], endpoints: [] as Row[], sensitiveFields: [] as Row[],
    riskRules: [] as Row[], riskFacts: [] as Row[], factEvidences: [] as Row[],
    graphEdges: [] as Row[], whitelists: [] as Row[],
  };
  const push = (list: Row[], prefix: string, data: Row, defaults: Row = {}) => {
    const rec = { id: id(prefix), ...defaults, ...data };
    list.push(rec);
    return rec;
  };
  const upd = (list: Row[], where: { id: string }, data: Row) => {
    const rec = list.find((r) => r.id === where.id);
    if (!rec) throw new Error(`Missing record ${where.id}`);
    return Object.assign(rec, data);
  };
  const has = (r: Row, k: Row) => Object.entries(k).every(([f, v]) => r[f] === v);

  const mock = {
    asset: {
      findUnique: async ({ where }: { where: { host?: string; id?: string } }) =>
        store.assets.find((a) => (where.host ? a.host === where.host : a.id === where.id)) ?? null,
      create: async ({ data }: { data: Row }) =>
        push(store.assets, "asset", data, { serviceName: null, owner: null, tags: [], inventoryExcluded: false }),
      update: async ({ where, data }: { where: { id: string }; data: Row }) => upd(store.assets, where, data),
    },
    apiEndpoint: {
      findUnique: async ({ where }: { where: { id?: string; assetId_method_normalizedPath_observedPort?: Row } }) => {
        const k = where.assetId_method_normalizedPath_observedPort;
        return (k ? store.endpoints.find((e) => has(e, k)) : store.endpoints.find((e) => e.id === where.id)) ?? null;
      },
      create: async ({ data }: { data: Row }) => push(store.endpoints, "ep", data),
      update: async ({ where, data }: { where: { id: string }; data: Row }) => upd(store.endpoints, where, data),
    },
    sensitiveField: {
      findUnique: async ({ where }: { where: { endpointId_direction_jsonPath_dataType: Row } }) =>
        store.sensitiveFields.find((f) => has(f, where.endpointId_direction_jsonPath_dataType)) ?? null,
      create: async ({ data }: { data: Row }) => push(store.sensitiveFields, "sf", data),
      update: async ({ where, data }: { where: { id: string }; data: Row }) => upd(store.sensitiveFields, where, data),
    },
    riskRule: {
      findMany: async () => [...store.riskRules],
      upsert: async ({ where, create, update }: { where: { code: string }; create: Row; update: Row }) => {
        const cur = store.riskRules.find((r) => r.code === where.code);
        return cur ? Object.assign(cur, update) : push(store.riskRules, "rule", create);
      },
    },
    riskFact: {
      findUnique: async ({ where }: { where: { assetId_endpointId_ruleId: Row } }) =>
        store.riskFacts.find((f) => has(f, where.assetId_endpointId_ruleId)) ?? null,
      create: async ({ data }: { data: Row }) =>
        push(store.riskFacts, "fact", data, {
          assignee: null, resolutionNote: null, excludedAt: null, excludedReason: null, supersededByFactId: null,
        }),
      update: async ({ where, data }: { where: { id: string }; data: Row }) => upd(store.riskFacts, where, data),
    },
    factEvidence: {
      create: async ({ data }: { data: Row }) => push(store.factEvidences, "ev", data),
      findMany: async ({ where }: { where: { factId: string } }) =>
        store.factEvidences.filter((e) => e.factId === where.factId),
      deleteMany: async ({ where }: { where: { id: { in: string[] } } }) => {
        const del = new Set(where.id.in);
        const before = store.factEvidences.length;
        store.factEvidences = store.factEvidences.filter((e) => !del.has(e.id as string));
        return { count: before - store.factEvidences.length };
      },
    },
    graphEdge: { upsert: async ({ create }: { create: Row }) => push(store.graphEdges, "edge", create) },
    ingestWhitelist: { findMany: async () => [...store.whitelists] },
  };
  return { db: mock as unknown as PrismaClient, store };
}

function makeEvent(overrides: Partial<IngestEvent> = {}): IngestEvent {
  return {
    occurredAt: "2026-12-07T10:00:00.000Z", host: "app.demo.local", method: "POST",
    rawPath: "/api/user/auth", normalizedPath: "/api/user/auth", statusCode: 200,
    authType: "bearer", sourceIp: "10.10.0.15", actorHash: "act_abcdef1234567890",
    responseBytes: 512, idTokenSample: "", findings: [], securitySignals: [],
    maskedRequest: { queryKeys: [], headerKeys: ["authorization"], maskedQuery: "", contentType: "application/json" },
    maskedResponseSnippet: '{"ok":true}', requestKeys: ["$.username"], responseKeys: ["$.token"],
    ...overrides,
  };
}

describe("fact-eligibility", () => {
  it("always enforces ELIGIBLE_FACT_WHERE across status filters and attaches factId", () => {
    expect(ELIGIBLE_FACT_WHERE).toEqual({
      excludedAt: null,
      status: { not: "false_positive" },
      asset: { inventoryExcluded: false },
      evidences: { some: {} },
    });
    for (const params of [{ status: "active" }, { status: "fixed" }, { status: "" }, { status: "false_positive" }, { factId: "fact_focus_123" }]) {
      expect(buildFactListWhere(params).AND).toEqual(expect.arrayContaining([ELIGIBLE_FACT_WHERE]));
    }
    expect(buildFactListWhere({ factId: "fact_focus_123" }).AND).toEqual(expect.arrayContaining([{ id: "fact_focus_123" }]));
  });

  it("rejects excluded/false_positive/zero-evidence/excluded-asset facts and allows active or real fixed facts", () => {
    expect(isFactEligible({ excludedAt: new Date(), status: "open", asset: { inventoryExcluded: false }, evidenceCount: 1 })).toBe(false);
    expect(isFactEligible({ excludedAt: null, status: "false_positive", asset: { inventoryExcluded: false }, evidenceCount: 1 })).toBe(false);
    expect(isFactEligible({ excludedAt: null, status: "open", asset: { inventoryExcluded: false }, evidences: [] })).toBe(false);
    expect(isFactEligible({ excludedAt: null, status: "open", asset: { inventoryExcluded: false }, evidenceCount: 0 })).toBe(false);
    expect(isFactEligible({ excludedAt: null, status: "open", asset: { inventoryExcluded: true }, evidenceCount: 2 })).toBe(false);
    for (const status of ["open", "confirmed", "observing", "fixed"]) {
      expect(isFactEligible({ excludedAt: null, status, asset: { inventoryExcluded: false }, evidenceCount: 1 })).toBe(true);
    }
  });

  it("classifies benign auth JWT response hits accurately", () => {
    expect(isBenignAuthJwtResponseSecretHit("/api/user/auth", ["jwt"])).toBe(true);
    expect(isBenignAuthJwtResponseSecretHit("/api/user/auth", ["jwt", "aliyun_ak"])).toBe(false);
    expect(isBenignAuthJwtResponseSecretHit("/api/user/auth", ["private_key"])).toBe(false);
    expect(isBenignAuthJwtResponseSecretHit("/api/v1/customers", ["jwt"])).toBe(false);
  });

  it("skips SECRET_KEY_RESPONSE_LEAK for JWT-only POST /api/user/auth but triggers when aliyun_ak leaks", async () => {
    const { db, store } = createMockDb();
    const windowStore = new SlidingWindowStore();
    const jwtFinding = { direction: "response_body", jsonPath: "$.data.token", dataType: "jwt", level: "L4", matchedCount: 1, maskedSample: "eyJ***" } as const;
    await ingestEvents([makeEvent({ findings: [jwtFinding] })], { db, windowStore });
    const secretRule = () => store.riskRules.find((r) => r.code === "SECRET_KEY_RESPONSE_LEAK");
    expect(store.riskFacts.some((f) => f.ruleId === secretRule()?.id)).toBe(false);

    const akFinding = { direction: "response_body", jsonPath: "$.data.ak", dataType: "aliyun_ak", level: "L4", matchedCount: 1, maskedSample: "LTAI***" } as const;
    await ingestEvents([makeEvent({ findings: [jwtFinding, akFinding] })], { db, windowStore });
    expect(store.riskFacts.some((f) => f.ruleId === secretRule()?.id)).toBe(true);
  });

  it("never reopens or clears excludedAt when matching traffic arrives for an already excluded fact", async () => {
    const { db, store } = createMockDb();
    const windowStore = new SlidingWindowStore();
    const ev = makeEvent({
      authType: "none", rawPath: "/api/v1/customers", normalizedPath: "/api/v1/customers",
      findings: [{ direction: "response_body", jsonPath: "$.phone", dataType: "cn_phone", level: "L3", matchedCount: 1, maskedSample: "138****5678" }],
    });
    await ingestEvents([ev], { db, windowStore });
    const rule = store.riskRules.find((r) => r.code === "UNAUTH_SENSITIVE_PLAINTEXT")!;
    const fact = store.riskFacts.find((f) => f.ruleId === rule.id)!;
    const excludedAt = new Date("2026-12-07T08:00:00.000Z");
    Object.assign(fact, { status: "fixed", excludedAt, excludedReason: "superseded_by_primary_fact" });
    const beforeCount = fact.occurrenceCount;

    const res = await ingestEvents([ev], { db, windowStore });
    expect(fact.excludedAt).toEqual(excludedAt);
    expect(fact.status).toBe("fixed");
    expect(fact.occurrenceCount).toBe(beforeCount);
    expect(res.factsReopened).toBe(0);
  });

  it("validates reversible exclusion migration SQL preserves data and real fixed records", () => {
    const sql = readFileSync(
      path.resolve(process.cwd(), "prisma/migrations/20261207160000_reversible_fact_exclusion/migration.sql"),
      "utf8"
    );
    expect(sql).not.toMatch(/\bDELETE\s+FROM\b/i);
    expect(sql).not.toMatch(/\bTRUNCATE\b/i);
    for (const marker of [
      "原记录命中会话 JWT", "逐路径重复告警", "密码策略枚举",
      "原告警把签名路径当成了无鉴权请求", "NOT LIKE '%校验缺失%'", "NOT LIKE '%已部署%'",
    ]) {
      expect(sql).toContain(marker);
    }
  });
});
