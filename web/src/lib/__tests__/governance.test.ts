import { beforeEach, describe, expect, it } from "vitest";
import type { PrismaClient } from "@prisma/client";
import type { IngestEvent } from "../protocol";
import { SlidingWindowStore, ingestEvents } from "../ingest";
import {
  BUILTIN_RULE_VERSION,
  DAY_MS,
  buildBaselineSignatureFromFact,
  evaluateWhitelistHealth,
} from "../governance";
import { seedBuiltinRules } from "../../../prisma/seed";

interface MockStore {
  assets: Array<Record<string, unknown>>;
  endpoints: Array<Record<string, unknown>>;
  sensitiveFields: Array<Record<string, unknown>>;
  riskRules: Array<Record<string, unknown>>;
  riskFacts: Array<Record<string, unknown>>;
  factEvidences: Array<Record<string, unknown>>;
  graphEdges: Array<Record<string, unknown>>;
  whitelists: Array<Record<string, unknown>>;
}

function createGovernanceMockDb(): { db: PrismaClient; store: MockStore } {
  let seq = 0;
  const nextId = (prefix: string) => `${prefix}_${++seq}`;

  const store: MockStore = {
    assets: [],
    endpoints: [],
    sensitiveFields: [],
    riskRules: [],
    riskFacts: [],
    factEvidences: [],
    graphEdges: [],
    whitelists: [],
  };

  const mock = {
    asset: {
      findUnique: async ({ where }: { where: { host?: string; id?: string } }) =>
        store.assets.find((a) =>
          where.host ? a.host === where.host : a.id === where.id
        ) ?? null,
      create: async ({ data }: { data: Record<string, unknown> }) => {
        const rec = {
          id: nextId("asset"),
          serviceName: null,
          owner: null,
          tags: [],
          ...data,
        };
        store.assets.push(rec);
        return rec;
      },
      update: async ({
        where,
        data,
      }: {
        where: { id: string };
        data: Record<string, unknown>;
      }) => {
        const rec = store.assets.find((a) => a.id === where.id);
        if (!rec) throw new Error("Asset not found");
        Object.assign(rec, data);
        return rec;
      },
    },
    apiEndpoint: {
      findUnique: async ({
        where,
      }: {
        where: {
          id?: string;
          assetId_method_normalizedPath_observedPort?: {
            assetId: string;
            method: string;
            normalizedPath: string;
            observedPort: number;
          };
        };
      }) => {
        if (where.assetId_method_normalizedPath_observedPort) {
          const { assetId, method, normalizedPath, observedPort } =
            where.assetId_method_normalizedPath_observedPort;
          return (
            store.endpoints.find(
              (e) =>
                e.assetId === assetId &&
                e.method === method &&
                e.normalizedPath === normalizedPath &&
                e.observedPort === observedPort
            ) ?? null
          );
        }
        return store.endpoints.find((e) => e.id === where.id) ?? null;
      },
      create: async ({ data }: { data: Record<string, unknown> }) => {
        const rec = { id: nextId("ep"), ...data };
        store.endpoints.push(rec);
        return rec;
      },
      update: async ({
        where,
        data,
      }: {
        where: { id: string };
        data: Record<string, unknown>;
      }) => {
        const rec = store.endpoints.find((e) => e.id === where.id);
        if (!rec) throw new Error("Endpoint not found");
        Object.assign(rec, data);
        return rec;
      },
    },
    sensitiveField: {
      findUnique: async ({
        where,
      }: {
        where: {
          endpointId_direction_jsonPath_dataType: {
            endpointId: string;
            direction: string;
            jsonPath: string;
            dataType: string;
          };
        };
      }) => {
        const k = where.endpointId_direction_jsonPath_dataType;
        return (
          store.sensitiveFields.find(
            (f) =>
              f.endpointId === k.endpointId &&
              f.direction === k.direction &&
              f.jsonPath === k.jsonPath &&
              f.dataType === k.dataType
          ) ?? null
        );
      },
      create: async ({ data }: { data: Record<string, unknown> }) => {
        const rec = { id: nextId("sf"), ...data };
        store.sensitiveFields.push(rec);
        return rec;
      },
      update: async ({
        where,
        data,
      }: {
        where: { id: string };
        data: Record<string, unknown>;
      }) => {
        const rec = store.sensitiveFields.find((f) => f.id === where.id);
        if (!rec) throw new Error("SensitiveField not found");
        Object.assign(rec, data);
        return rec;
      },
    },
    riskRule: {
      findMany: async () => [...store.riskRules],
      findUnique: async ({
        where,
      }: {
        where: { code?: string; id?: string };
      }) =>
        store.riskRules.find((r) =>
          where.code ? r.code === where.code : r.id === where.id
        ) ?? null,
      create: async ({ data }: { data: Record<string, unknown> }) => {
        const rec = {
          id: nextId("rule"),
          ruleVersion: BUILTIN_RULE_VERSION,
          mode: "enforce",
          localOverrideJson: null,
          baselineUpdatedAt: null,
          ...data,
        };
        store.riskRules.push(rec);
        return rec;
      },
      update: async ({
        where,
        data,
      }: {
        where: { id: string };
        data: Record<string, unknown>;
      }) => {
        const rec = store.riskRules.find((r) => r.id === where.id);
        if (!rec) throw new Error("RiskRule not found");
        Object.assign(rec, data);
        return rec;
      },
      upsert: async ({
        where,
        create,
        update,
      }: {
        where: { code: string };
        create: Record<string, unknown>;
        update: Record<string, unknown>;
      }) => {
        const existing = store.riskRules.find((r) => r.code === where.code);
        if (existing) {
          Object.assign(existing, update);
          return existing;
        }
        const rec = {
          id: nextId("rule"),
          ruleVersion: BUILTIN_RULE_VERSION,
          mode: "enforce",
          localOverrideJson: null,
          baselineUpdatedAt: null,
          ...create,
        };
        store.riskRules.push(rec);
        return rec;
      },
    },
    riskFact: {
      findUnique: async ({
        where,
      }: {
        where: {
          assetId_endpointId_ruleId: {
            assetId: string;
            endpointId: string;
            ruleId: string;
          };
        };
      }) => {
        const k = where.assetId_endpointId_ruleId;
        return (
          store.riskFacts.find(
            (f) =>
              f.assetId === k.assetId &&
              f.endpointId === k.endpointId &&
              f.ruleId === k.ruleId
          ) ?? null
        );
      },
      create: async ({ data }: { data: Record<string, unknown> }) => {
        const rec = {
          id: nextId("fact"),
          assignee: null,
          resolutionNote: null,
          ...data,
        };
        store.riskFacts.push(rec);
        return rec;
      },
      update: async ({
        where,
        data,
      }: {
        where: { id: string };
        data: Record<string, unknown>;
      }) => {
        const rec = store.riskFacts.find((f) => f.id === where.id);
        if (!rec) throw new Error("RiskFact not found");
        Object.assign(rec, data);
        return rec;
      },
    },
    factEvidence: {
      create: async ({ data }: { data: Record<string, unknown> }) => {
        const rec = { id: nextId("ev"), ...data };
        store.factEvidences.push(rec);
        return rec;
      },
      findMany: async ({ where }: { where: { factId: string } }) =>
        store.factEvidences
          .filter((e) => e.factId === where.factId)
          .sort(
            (a, b) =>
              (b.occurredAt as Date).getTime() - (a.occurredAt as Date).getTime()
          ),
      deleteMany: async ({ where }: { where: { id: { in: string[] } } }) => {
        const toDelete = new Set(where.id.in);
        const before = store.factEvidences.length;
        store.factEvidences = store.factEvidences.filter(
          (e) => !toDelete.has(e.id as string)
        );
        return { count: before - store.factEvidences.length };
      },
    },
    graphEdge: {
      upsert: async ({
        where,
        create,
        update,
      }: {
        where: {
          fromType_fromId_relation_toType_toId: {
            fromType: string;
            fromId: string;
            relation: string;
            toType: string;
            toId: string;
          };
        };
        create: Record<string, unknown>;
        update: Record<string, unknown>;
      }) => {
        const k = where.fromType_fromId_relation_toType_toId;
        const existing = store.graphEdges.find(
          (e) =>
            e.fromType === k.fromType &&
            e.fromId === k.fromId &&
            e.relation === k.relation &&
            e.toType === k.toType &&
            e.toId === k.toId
        );
        if (existing) {
          const weightUpdate = update.weight as
            | { increment?: number }
            | undefined;
          if (weightUpdate?.increment) {
            existing.weight =
              (existing.weight as number) + weightUpdate.increment;
          }
          existing.lastSeenAt = update.lastSeenAt;
          existing.metadataJson = update.metadataJson;
          return existing;
        }
        const rec = { id: nextId("edge"), ...create };
        store.graphEdges.push(rec);
        return rec;
      },
    },
    ingestWhitelist: {
      findMany: async (args?: { where?: { status?: string } }) => {
        if (args?.where?.status) {
          return store.whitelists
            .filter((w) => (w.status ?? "active") === args.where!.status)
            .map((w) => ({ ...w }));
        }
        return store.whitelists.map((w) => ({ ...w }));
      },
      update: async ({
        where,
        data,
      }: {
        where: { id: string };
        data: Record<string, unknown>;
      }) => {
        const rec = store.whitelists.find((w) => w.id === where.id);
        if (!rec) throw new Error("Whitelist not found");
        for (const [key, val] of Object.entries(data)) {
          if (
            key === "hitCount" &&
            val &&
            typeof val === "object" &&
            "increment" in val
          ) {
            const inc = (val as { increment: number }).increment;
            rec.hitCount = ((rec.hitCount as number) ?? 0) + inc;
          } else {
            rec[key] = val;
          }
        }
        return rec;
      },
    },
  };

  return { db: mock as unknown as PrismaClient, store };
}

function makeEvent(overrides: Partial<IngestEvent> = {}): IngestEvent {
  return {
    occurredAt: "2026-12-06T10:00:00.000Z",
    host: "api.gov.local",
    method: "GET",
    rawPath: "/api/v1/customers/42",
    normalizedPath: "/api/v1/customers/{id}",
    statusCode: 200,
    authType: "none",
    sourceIp: "10.20.0.5",
    actorHash: "act_gov_001",
    responseBytes: 512,
    idTokenSample: "42",
    findings: [
      {
        direction: "response_body",
        jsonPath: "$.data.phone",
        dataType: "cn_phone",
        level: "L3",
        matchedCount: 2,
        maskedSample: "138****5678",
      },
    ],
    securitySignals: [],
    maskedRequest: {
      queryKeys: [],
      headerKeys: [],
      maskedQuery: "",
      contentType: "application/json",
    },
    maskedResponseSnippet: '{"data":{"phone":"138****5678"}}',
    requestKeys: [],
    responseKeys: ["$.data.phone"],
    ...overrides,
  };
}

describe("governance: rule observe mode, baseline overrides & whitelist TTL/drift", () => {
  let db: PrismaClient;
  let store: MockStore;
  let windowStore: SlidingWindowStore;

  beforeEach(() => {
    const mock = createGovernanceMockDb();
    db = mock.db;
    store = mock.store;
    windowStore = new SlidingWindowStore();
  });

  it("creates observing facts in observe mode, accumulates hits, and upgrades to open when switched to enforce", async () => {
    await seedBuiltinRules(db);
    const unauthRule = store.riskRules.find(
      (r) => r.code === "UNAUTH_SENSITIVE_PLAINTEXT"
    );
    expect(unauthRule).toBeDefined();
    unauthRule!.mode = "observe";

    // First hit under observe mode -> creates RiskFact with status = "observing"
    await ingestEvents([makeEvent()], { db, windowStore });

    const unauthFact = store.riskFacts.find((f) => f.ruleId === unauthRule!.id);
    expect(unauthFact).toBeDefined();
    expect(unauthFact!.status).toBe("observing");
    expect(unauthFact!.priorityScore as number).toBeGreaterThan(0);
    expect(unauthFact!.occurrenceCount).toBe(1);

    // Second hit still in observe mode -> stays observing, accumulates occurrenceCount & evidences
    await ingestEvents(
      [makeEvent({ occurredAt: "2026-12-06T10:05:00.000Z" })],
      { db, windowStore }
    );
    expect(unauthFact!.status).toBe("observing");
    expect(unauthFact!.occurrenceCount).toBe(2);
    expect(
      store.factEvidences.filter((e) => e.factId === unauthFact!.id).length
    ).toBe(2);

    // Switch rule to enforce mode -> next hit auto-promotes observing fact to open
    unauthRule!.mode = "enforce";
    unauthRule!.localOverrideJson = {mode:"enforce"};
    await ingestEvents(
      [makeEvent({ occurredAt: "2026-12-06T10:10:00.000Z" })],
      { db, windowStore }
    );
    expect(unauthFact!.status).toBe("open");
    expect(unauthFact!.occurrenceCount).toBe(3);
  });

  it("marks expired TTL whitelist as expired and does not exempt rule hits", async () => {
    await seedBuiltinRules(db);
    const nowMs = Date.parse("2026-12-06T12:00:00.000Z");

    store.whitelists.push({
      id: "wl_expired",
      scope: "rule",
      assetId: null,
      endpointId: null,
      ruleCode: "UNAUTH_SENSITIVE_PLAINTEXT",
      jsonPath: null,
      reason: "Temporary migration exemption",
      status: "active",
      expiresAt: new Date(nowMs - 60_000), // expired 1 minute ago
      hitCount: 3,
      lastHitAt: new Date(nowMs - 3600_000),
      driftReason: null,
      baselineSignatureJson: null,
      createdAt: new Date(nowMs - 7 * DAY_MS),
    });

    const res = await ingestEvents([makeEvent()], { db, windowStore, nowMs });

    const wl = store.whitelists.find((w) => w.id === "wl_expired")!;
    expect(wl.status).toBe("expired");
    expect(wl.hitCount).toBe(3); // unchanged
    expect(res.skippedByWhitelist).toBe(0);

    const unauthRule = store.riskRules.find(
      (r) => r.code === "UNAUTH_SENSITIVE_PLAINTEXT"
    )!;
    const fact = store.riskFacts.find((f) => f.ruleId === unauthRule.id);
    expect(fact).toBeDefined();
    // Expiry restores detection, but a passive phone match alone needs review.
    expect(fact!.status).toBe("observing");
    expect(fact!.occurrenceCount).toBe(1);
  });

  it("triggers drift circuit-breaker on L3 -> L4 sensitivity escalation (cn_phone baseline encountering china_id_card)", async () => {
    await seedBuiltinRules(db);
    const nowMs = Date.parse("2026-12-06T12:00:00.000Z");

    store.whitelists.push({
      id: "wl_drift_level",
      scope: "rule",
      assetId: null,
      endpointId: null,
      ruleCode: "UNAUTH_SENSITIVE_PLAINTEXT",
      jsonPath: null,
      reason: "Only masked phone approved",
      status: "active",
      expiresAt: new Date(nowMs + 30 * DAY_MS),
      hitCount: 1,
      lastHitAt: new Date(nowMs - 3600_000),
      driftReason: null,
      baselineSignatureJson: {
        maxLevel: "L3",
        dataTypes: ["cn_phone"],
        maxBatchCount: 5,
      },
      createdAt: new Date(nowMs - DAY_MS),
    });

    const res = await ingestEvents(
      [
        makeEvent({
          findings: [
            {
              direction: "response_body",
              jsonPath: "$.data.idCard",
              dataType: "china_id_card",
              level: "L4",
              matchedCount: 1,
              maskedSample: "110101********1234",
            },
          ],
        }),
      ],
      { db, windowStore, nowMs }
    );

    const wl = store.whitelists.find((w) => w.id === "wl_drift_level")!;
    expect(wl.status).toBe("drifted");
    expect(typeof wl.driftReason).toBe("string");
    expect((wl.driftReason as string).length).toBeGreaterThan(0);
    expect(wl.driftReason as string).toContain("L4");
    expect(wl.driftReason as string).toContain("china_id_card");
    expect(res.skippedByWhitelist).toBe(0);

    const unauthRule = store.riskRules.find(
      (r) => r.code === "UNAUTH_SENSITIVE_PLAINTEXT"
    )!;
    expect(store.riskFacts.some((f) => f.ruleId === unauthRule.id)).toBe(true);
  });

  it("triggers drift circuit-breaker on 5x batch count surge (>= max(10, baseline * 5))", async () => {
    await seedBuiltinRules(db);
    const nowMs = Date.parse("2026-12-06T12:00:00.000Z");

    store.whitelists.push({
      id: "wl_drift_batch",
      scope: "rule",
      assetId: null,
      endpointId: null,
      ruleCode: "UNAUTH_SENSITIVE_PLAINTEXT",
      jsonPath: null,
      reason: "Small phone list approved (up to 5)",
      status: "active",
      expiresAt: new Date(nowMs + 30 * DAY_MS),
      hitCount: 0,
      lastHitAt: null,
      driftReason: null,
      baselineSignatureJson: {
        maxLevel: "L3",
        dataTypes: ["cn_phone"],
        maxBatchCount: 5,
      },
      createdAt: new Date(nowMs - DAY_MS),
    });

    // Baseline is 5 -> threshold = max(10, 5*5) = 25; send 25 records
    const res = await ingestEvents(
      [
        makeEvent({
          findings: [
            {
              direction: "response_body",
              jsonPath: "$.data.phones",
              dataType: "cn_phone",
              level: "L3",
              matchedCount: 25,
              maskedSample: "138****5678",
            },
          ],
        }),
      ],
      { db, windowStore, nowMs }
    );

    const wl = store.whitelists.find((w) => w.id === "wl_drift_batch")!;
    expect(wl.status).toBe("drifted");
    expect(wl.driftReason as string).toContain("25");
    expect(res.skippedByWhitelist).toBe(0);

    const unauthRule = store.riskRules.find(
      (r) => r.code === "UNAUTH_SENSITIVE_PLAINTEXT"
    )!;
    expect(store.riskFacts.some((f) => f.ruleId === unauthRule.id)).toBe(true);
  });

  it("increments hitCount and updates lastHitAt on valid whitelist exemption", async () => {
    await seedBuiltinRules(db);
    const nowMs = Date.parse("2026-12-06T12:00:00.000Z");
    const eventTime1 = "2026-12-06T11:50:00.000Z";
    const eventTime2 = "2026-12-06T11:55:00.000Z";

    store.whitelists.push({
      id: "wl_valid",
      scope: "rule",
      assetId: null,
      endpointId: null,
      ruleCode: "UNAUTH_SENSITIVE_PLAINTEXT",
      jsonPath: null,
      reason: "Approved public directory phones",
      status: "active",
      expiresAt: new Date(nowMs + 15 * DAY_MS),
      hitCount: 0,
      lastHitAt: null,
      driftReason: null,
      baselineSignatureJson: {
        maxLevel: "L3",
        dataTypes: ["cn_phone"],
        maxBatchCount: 5,
      },
      createdAt: new Date(nowMs - DAY_MS),
    });

    const first = await ingestEvents([makeEvent({ occurredAt: eventTime1 })], {
      db,
      windowStore,
      nowMs,
    });
    expect(first.skippedByWhitelist).toBe(1);

    const wl = store.whitelists.find((w) => w.id === "wl_valid")!;
    expect(wl.status).toBe("active");
    expect(wl.hitCount).toBe(1);
    expect((wl.lastHitAt as Date).toISOString()).toBe(eventTime1);

    const second = await ingestEvents([makeEvent({ occurredAt: eventTime2 })], {
      db,
      windowStore,
      nowMs,
    });
    expect(second.skippedByWhitelist).toBe(1);
    expect(wl.hitCount).toBe(2);
    expect((wl.lastHitAt as Date).toISOString()).toBe(eventTime2);

    const unauthRule = store.riskRules.find(
      (r) => r.code === "UNAUTH_SENSITIVE_PLAINTEXT"
    )!;
    expect(store.riskFacts.some((f) => f.ruleId === unauthRule.id)).toBe(false);
  });

  it("seedBuiltinRules updates baseline metadata without clobbering localOverrideJson customizations", async () => {
    await seedBuiltinRules(db);

    const target = store.riskRules.find(
      (r) => r.code === "UNAUTH_SENSITIVE_PLAINTEXT"
    )!;
    // Simulate team local overrides
    target.enabled = false;
    target.severity = "medium";
    target.mode = "observe";
    target.remediation = "团队自定义整改手册";
    target.description = "旧版描述";
    target.ruleVersion = "2026.11.0";
    target.localOverrideJson = {
      enabled: false,
      severity: "medium",
      mode: "observe",
      remediation: "团队自定义整改手册",
    };

    await seedBuiltinRules(db);

    // Baseline metadata updated
    expect(target.ruleVersion).toBe(BUILTIN_RULE_VERSION);
    expect(target.description).not.toBe("旧版描述");
    expect(target.baselineUpdatedAt).toBeInstanceOf(Date);

    // Local overrides strictly preserved
    expect(target.enabled).toBe(false);
    expect(target.severity).toBe("medium");
    expect(target.mode).toBe("observe");
    expect(target.remediation).toBe("团队自定义整改手册");
  });

  it("computes whitelist health flags (isExpiringSoon, isZombie) and extracts fact baseline signatures", () => {
    const nowMs = Date.parse("2026-12-06T12:00:00.000Z");

    const expiringSoon = evaluateWhitelistHealth(
      {
        status: "active",
        expiresAt: new Date(nowMs + 2 * DAY_MS),
        hitCount: 5,
        lastHitAt: new Date(nowMs - DAY_MS),
        createdAt: new Date(nowMs - 5 * DAY_MS),
      },
      nowMs
    );
    expect(expiringSoon.isExpiringSoon).toBe(true);
    expect(expiringSoon.isZombie).toBe(false);

    const zombieUnused = evaluateWhitelistHealth(
      {
        status: "active",
        expiresAt: null,
        hitCount: 0,
        lastHitAt: null,
        createdAt: new Date(nowMs - 35 * DAY_MS),
      },
      nowMs
    );
    expect(zombieUnused.isZombie).toBe(true);

    const zombieIdle = evaluateWhitelistHealth(
      {
        status: "active",
        expiresAt: null,
        hitCount: 12,
        lastHitAt: new Date(nowMs - 95 * DAY_MS),
        createdAt: new Date(nowMs - 120 * DAY_MS),
      },
      nowMs
    );
    expect(zombieIdle.isZombie).toBe(true);

    const sig = buildBaselineSignatureFromFact({
      maxAffectedRecords: 4,
      sensitiveFields: [
        {
          dataType: "cn_phone",
          level: "L3",
          maxBatchCount: 6,
          jsonPath: "$.data.phone",
        },
        {
          dataType: "email",
          level: "L2",
          maxBatchCount: 2,
          jsonPath: "$.data.email",
        },
      ],
      evidences: [{ matchedDataTypes: ["cn_phone"], matchedCount: 3 }],
    });
    expect(sig).toEqual({
      maxLevel: "L3",
      dataTypes: ["cn_phone", "email"],
      maxBatchCount: 6,
    });
  });
});
