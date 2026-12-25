import { readFileSync } from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import type { PrismaClient } from "@prisma/client";
import type { IngestEvent } from "../protocol";
import {
  ELIGIBLE_FACT_WHERE,
  RISK_EVIDENCE_WHERE,
  LOOPBACK_CLEARTEXT_PASSWORD_TITLE_PREFIX,
  buildFactListWhere,
  isBenignAuthCredentialShadowFlow,
  isBenignAuthJwtOnlyResponse,
  isBenignAuthJwtResponseSecretHit,
  isFactEligible,
  isHttpsTerminatedLoopbackPlaintextPassword,
  isReviewedPrototypeMockPreviewHit,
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
      AND:{NOT:{source:"external",status:{in:["open","reopened","observing"]},rule:{code:"EXT_FEED_SIGMA_079E9C1C59FEEA0C9A483F2A"}}},
      excludedAt: null,
      status: { not: "false_positive" },
      asset: { inventoryExcluded: false },
      evidences: { some: RISK_EVIDENCE_WHERE },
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

  it("skips SECRET_KEY_RESPONSE_LEAK for POST /auth/register-by-phone returning token + refreshToken JWTs, but alerts on password/private_key leak", async () => {
    const { db, store } = createMockDb();
    const windowStore = new SlidingWindowStore();
    const path = "/ha_smart_city/wx/api/v1/auth/register-by-phone";
    const tokenFinding = { direction: "response_body", jsonPath: "$.data.token", dataType: "jwt", level: "L4", matchedCount: 1, maskedSample: "eyJ***" } as const;
    const refreshFinding = { direction: "response_body", jsonPath: "$.data.refreshToken", dataType: "jwt", level: "L4", matchedCount: 1, maskedSample: "eyJ***" } as const;

    await ingestEvents([
      makeEvent({
        method: "POST",
        rawPath: path,
        normalizedPath: path,
        authType: "none",
        findings: [tokenFinding, refreshFinding],
      }),
    ], { db, windowStore });

    const secretRule = () => store.riskRules.find((r) => r.code === "SECRET_KEY_RESPONSE_LEAK");
    const unauthRule = () => store.riskRules.find((r) => r.code === "UNAUTH_SENSITIVE_PLAINTEXT");
    expect(store.riskFacts.some((f) => f.ruleId === secretRule()?.id)).toBe(false);
    expect(store.riskFacts.some((f) => f.ruleId === unauthRule()?.id)).toBe(false);

    // Same endpoint leaking a real password or private key must still raise SECRET_KEY_RESPONSE_LEAK
    const pwdFinding = { direction: "response_body", jsonPath: "$.data.password", dataType: "password", level: "L4", matchedCount: 1, maskedSample: "secret***" } as const;
    await ingestEvents([
      makeEvent({
        method: "POST",
        rawPath: path,
        normalizedPath: path,
        authType: "none",
        findings: [tokenFinding, refreshFinding, pwdFinding],
      }),
    ], { db, windowStore });
    expect(store.riskFacts.some((f) => f.ruleId === secretRule()?.id && f.status === "open")).toBe(true);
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

  it("strictly scopes reviewed prototype mock preview hits and rejects unreviewed or secret leaks", () => {
    const mockPath =
      "/task-sprite/library/preview-sandbox/sig_token.abc/bundle/prototype/js/mock-data.js";
    const dataPath =
      "/task-sprite/library/preview-sandbox/sig_token.abc/bundle/prototype/js/data.js?v=2";
    expect(
      isReviewedPrototypeMockPreviewHit({
        host: "tbtparent.me",
        method: "GET",
        pathTemplate: mockPath,
        responseSnippet: "// 我的句容模拟数据：仅供原型演示使用的虚构数据",
        responseDataTypes: ["cn_phone", "china_id_card"],
      })
    ).toBe(true);
    expect(
      isReviewedPrototypeMockPreviewHit({
        host: "tbtparent.me",
        method: "GET",
        pathTemplate: dataPath,
        responseSnippet: "// 救助申请原型 Mock 数据层",
        responseDataTypes: ["cn_phone"],
      })
    ).toBe(true);
    // Reject wrong host, non-GET, other JS/HTML preview files, missing mock declaration, or real secrets
    expect(
      isReviewedPrototypeMockPreviewHit({
        host: "other.example.com",
        method: "GET",
        pathTemplate: mockPath,
        responseSnippet: "// 原型演示虚构数据",
        responseDataTypes: ["cn_phone"],
      })
    ).toBe(false);
    expect(
      isReviewedPrototypeMockPreviewHit({
        host: "tbtparent.me",
        method: "POST",
        pathTemplate: mockPath,
        responseSnippet: "// 原型演示虚构数据",
        responseDataTypes: ["cn_phone"],
      })
    ).toBe(false);
    expect(
      isReviewedPrototypeMockPreviewHit({
        host: "tbtparent.me",
        method: "GET",
        pathTemplate: "/task-sprite/library/preview-sandbox/sig_token.abc/bundle/index.html",
        responseSnippet: "// 原型演示虚构数据",
        responseDataTypes: ["cn_phone"],
      })
    ).toBe(false);
    expect(
      isReviewedPrototypeMockPreviewHit({
        host: "tbtparent.me",
        method: "GET",
        pathTemplate: "/task-sprite/library/preview-sandbox/sig_token.abc/bundle/prototype/js/app.js",
        responseSnippet: "// 原型演示虚构数据",
        responseDataTypes: ["cn_phone"],
      })
    ).toBe(false);
    expect(
      isReviewedPrototypeMockPreviewHit({
        host: "tbtparent.me",
        method: "GET",
        pathTemplate: mockPath,
        responseSnippet: "export const users = [{ phone: '138****5678' }];",
        responseDataTypes: ["cn_phone"],
      })
    ).toBe(false);
    expect(
      isReviewedPrototypeMockPreviewHit({
        host: "tbtparent.me",
        method: "GET",
        pathTemplate: mockPath,
        responseSnippet: "// 原型演示虚构数据",
        responseDataTypes: ["cn_phone", "aliyun_ak"],
      })
    ).toBe(false);
    expect(
      isReviewedPrototypeMockPreviewHit({
        host: "tbtparent.me",
        method: "GET",
        pathTemplate: "/api/visitor/list",
        responseSnippet: "// 原型演示虚构数据",
        responseDataTypes: ["cn_phone"],
      })
    ).toBe(false);
  });

  it("skips SHADOW_API_SENSITIVE_FLOW/UNAUTH_SENSITIVE_PLAINTEXT only for declared reviewed prototype mock JS", async () => {
    const { db, store } = createMockDb();
    const windowStore = new SlidingWindowStore();
    const mockPath =
      "/task-sprite/library/preview-sandbox/sig_token.abc/bundle/prototype/js/mock-data.js";
    await ingestEvents(
      [
        makeEvent({
          host: "tbtparent.me",
          method: "GET",
          rawPath: mockPath,
          normalizedPath: mockPath,
          authType: "none",
          maskedResponseSnippet: "// 我的句容模拟数据原型演示虚构数据\nconst phone = '138****5678';",
          findings: [
            {
              direction: "response_body",
              jsonPath: "$raw",
              dataType: "cn_phone",
              level: "L3",
              matchedCount: 2,
              maskedSample: "138****5678",
            },
            {
              direction: "response_body",
              jsonPath: "$raw",
              dataType: "china_id_card",
              level: "L4",
              matchedCount: 2,
              maskedSample: "321***********1234",
            },
          ],
        }),
      ],
      { db, windowStore }
    );
    const ruleCodeById = new Map(
      store.riskRules.map((r) => [r.id as string, r.code as string])
    );
    const firedCodes = new Set(
      store.riskFacts.map((f) => ruleCodeById.get(f.ruleId as string))
    );
    expect(firedCodes.has("SHADOW_API_SENSITIVE_FLOW")).toBe(false);
    expect(firedCodes.has("UNAUTH_SENSITIVE_PLAINTEXT")).toBe(false);
  });

  it("still creates risk facts for preview JS lacking mock declaration or leaking aliyun_ak", async () => {
    const mockPath =
      "/task-sprite/library/preview-sandbox/sig_token/bundle/prototype/js/mock-data.js";
    const otherJsPath =
      "/task-sprite/library/preview-sandbox/sig_token/bundle/prototype/js/real-config.js";

    // Case 1: Same mock-data.js WITHOUT prototype mock declaration still triggers risk facts
    const run1 = createMockDb();
    await ingestEvents(
      [
        makeEvent({
          host: "tbtparent.me",
          method: "GET",
          rawPath: mockPath,
          normalizedPath: mockPath,
          authType: "none",
          maskedResponseSnippet: "export const contacts = [{ phone: '138****5678' }];",
          findings: [
            {
              direction: "response_body",
              jsonPath: "$raw",
              dataType: "cn_phone",
              level: "L3",
              matchedCount: 2,
              maskedSample: "138****5678",
            },
          ],
        }),
      ],
      { db: run1.db, windowStore: new SlidingWindowStore() }
    );
    const codes1 = new Set(
      run1.store.riskFacts.map(
        (f) => run1.store.riskRules.find((r) => r.id === f.ruleId)?.code
      )
    );
    expect(codes1.has("SHADOW_API_SENSITIVE_FLOW")).toBe(true);
    expect(codes1.has("UNAUTH_SENSITIVE_PLAINTEXT")).toBe(true);

    // Case 1b: Other JS file in the same preview directory even with mock comment still triggers risk facts
    const run1b = createMockDb();
    await ingestEvents(
      [
        makeEvent({
          host: "tbtparent.me",
          method: "GET",
          rawPath: otherJsPath,
          normalizedPath: otherJsPath,
          authType: "none",
          maskedResponseSnippet: "// 原型演示虚构数据\nexport const contacts = [{ phone: '138****5678' }];",
          findings: [
            {
              direction: "response_body",
              jsonPath: "$raw",
              dataType: "cn_phone",
              level: "L3",
              matchedCount: 2,
              maskedSample: "138****5678",
            },
          ],
        }),
      ],
      { db: run1b.db, windowStore: new SlidingWindowStore() }
    );
    const codes1b = new Set(
      run1b.store.riskFacts.map(
        (f) => run1b.store.riskRules.find((r) => r.id === f.ruleId)?.code
      )
    );
    expect(codes1b.has("SHADOW_API_SENSITIVE_FLOW")).toBe(true);
    expect(codes1b.has("UNAUTH_SENSITIVE_PLAINTEXT")).toBe(true);

    // Case 2: Same mock-data.js WITH prototype mock declaration BUT leaking aliyun_ak
    const run2 = createMockDb();
    await ingestEvents(
      [
        makeEvent({
          host: "tbtparent.me",
          method: "GET",
          rawPath: mockPath,
          normalizedPath: mockPath,
          authType: "none",
          maskedResponseSnippet: "// 原型演示虚构数据\nconst ak = 'LTAI****1234';",
          findings: [
            {
              direction: "response_body",
              jsonPath: "$raw",
              dataType: "aliyun_ak",
              level: "L4",
              matchedCount: 1,
              maskedSample: "LTAI****1234",
            },
          ],
        }),
      ],
      { db: run2.db, windowStore: new SlidingWindowStore() }
    );
    const codes2 = new Set(
      run2.store.riskFacts.map(
        (f) => run2.store.riskRules.find((r) => r.id === f.ruleId)?.code
      )
    );
    expect(codes2.has("SECRET_KEY_RESPONSE_LEAK")).toBe(true);
    expect(codes2.has("SHADOW_API_SENSITIVE_FLOW")).toBe(true);
    expect(codes2.has("UNAUTH_SENSITIVE_PLAINTEXT")).toBe(true);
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
      "legacy_signed_preview_mock_asset", "a.host = 'tbtparent.me'",
      "r.code = 'SHADOW_API_SENSITIVE_FLOW'", "f.status = 'observing'",
      "已核对生产预览签名校验", "原型演示", "Mock 数据层", "虚构数据",
    ]) {
      expect(sql).toContain(marker);
    }
  });

  it("classifies benign auth JWT-only responses and skips UNAUTH_SENSITIVE_PLAINTEXT only when JWT is the sole high-sensitivity response hit", async () => {
    expect(isBenignAuthJwtOnlyResponse("/flowcraft/api/v1/auth/login", ["jwt"])).toBe(true);
    expect(isBenignAuthJwtOnlyResponse("/flowcraft/api/v1/auth/login", ["jwt", "cn_phone"])).toBe(false);
    expect(isBenignAuthJwtOnlyResponse("/flowcraft/api/v1/auth/login", ["jwt", "china_id_card"])).toBe(false);
    expect(isBenignAuthJwtOnlyResponse("/flowcraft/api/v1/auth/login", ["jwt", "bank_card"])).toBe(false);
    expect(isBenignAuthJwtOnlyResponse("/flowcraft/api/v1/auth/login", ["jwt", "aliyun_ak"])).toBe(false);
    expect(isBenignAuthJwtOnlyResponse("/flowcraft/api/v1/auth/login", ["jwt", "private_key"])).toBe(false);
    expect(isBenignAuthJwtOnlyResponse("/flowcraft/api/v1/auth/login", ["jwt", "password"])).toBe(false);
    expect(isBenignAuthJwtOnlyResponse("/api/v1/orders", ["jwt"])).toBe(false);

    const jwtFinding = {
      direction: "response_body",
      jsonPath: "$.data.accessToken",
      dataType: "jwt",
      level: "L4",
      matchedCount: 1,
      maskedSample: "eyJ***",
    } as const;

    // 1. POST /flowcraft/api/v1/auth/login with authType=none returning only JWT does NOT trigger UNAUTH_SENSITIVE_PLAINTEXT
    const jwtOnlyRun = createMockDb();
    await ingestEvents(
      [
        makeEvent({
          host: "flowcraft.example.com",
          method: "POST",
          rawPath: "/flowcraft/api/v1/auth/login",
          normalizedPath: "/flowcraft/api/v1/auth/login",
          authType: "none",
          findings: [jwtFinding],
        }),
      ],
      { db: jwtOnlyRun.db, windowStore: new SlidingWindowStore() }
    );
    const jwtOnlyCodes = new Set(
      jwtOnlyRun.store.riskFacts.map(
        (f) => jwtOnlyRun.store.riskRules.find((r) => r.id === f.ruleId)?.code
      )
    );
    expect(jwtOnlyCodes.has("UNAUTH_SENSITIVE_PLAINTEXT")).toBe(false);
    expect(jwtOnlyCodes.has("SECRET_KEY_RESPONSE_LEAK")).toBe(false);

    // 2. Same login path returning JWT + cn_phone / china_id_card retains the PII evidence without assuming an unauthenticated disclosure
    const piiLeakRun = createMockDb();
    await ingestEvents(
      [
        makeEvent({
          host: "flowcraft.example.com",
          method: "POST",
          rawPath: "/flowcraft/api/v1/auth/login",
          normalizedPath: "/flowcraft/api/v1/auth/login",
          authType: "none",
          findings: [
            jwtFinding,
            {
              direction: "response_body",
              jsonPath: "$.data.user.phone",
              dataType: "cn_phone",
              level: "L3",
              matchedCount: 1,
              maskedSample: "138****5678",
            },
            {
              direction: "response_body",
              jsonPath: "$.data.user.idCard",
              dataType: "china_id_card",
              level: "L4",
              matchedCount: 1,
              maskedSample: "320***********1234",
            },
          ],
        }),
      ],
      { db: piiLeakRun.db, windowStore: new SlidingWindowStore() }
    );
    const unauthRule = piiLeakRun.store.riskRules.find(
      (r) => r.code === "UNAUTH_SENSITIVE_PLAINTEXT"
    );
    const unauthFact = piiLeakRun.store.riskFacts.find((f) => f.ruleId === unauthRule?.id);
    expect(unauthFact).toBeDefined();
    expect(unauthFact).toMatchObject({status:"observing", severity:"medium"});
  });

  it("grades CLEARTEXT_PASSWORD_TRANSPORT as low for HTTPS-terminated loopback hops and high for public/non-loopback HTTP", async () => {
    expect(
      isHttpsTerminatedLoopbackPlaintextPassword({
        plaintextHttp: { scope: "loopback", destinationPort: 3218 },
        requestHeaders: {
          "X-Forwarded-Proto": "https",
          Origin: "https://tbtparent.me",
          Referer: "https://tbtparent.me/login",
        },
      })
    ).toBe(true);
    expect(
      isHttpsTerminatedLoopbackPlaintextPassword({
        transport: "loopback_http",
        requestHeaders: {
          Origin: "https://tbtparent.me",
        },
      })
    ).toBe(true);
    expect(
      isHttpsTerminatedLoopbackPlaintextPassword({
        plaintextHttp: { scope: "loopback", destinationPort: 3218 },
        requestHeaders: { "X-Forwarded-Proto": "http" },
      })
    ).toBe(false);
    expect(
      isHttpsTerminatedLoopbackPlaintextPassword({
        plaintextHttp: { scope: "loopback", destinationPort: 3218 },
        requestHeaders: { Origin: "http://tbtparent.me" },
      })
    ).toBe(false);
    expect(
      isHttpsTerminatedLoopbackPlaintextPassword({
        plaintextHttp: { scope: "loopback", destinationPort: 3218 },
        requestHeaders: { Referer: "http://121.196.245.95/login" },
      })
    ).toBe(false);
    expect(
      isHttpsTerminatedLoopbackPlaintextPassword({
        plaintextHttp: { scope: "non_loopback", destinationPort: 80 },
        requestHeaders: { "X-Forwarded-Proto": "https" },
      })
    ).toBe(false);

    const passwordFinding = {
      direction: "request_body",
      jsonPath: "$.password",
      dataType: "password",
      level: "L4",
      matchedCount: 1,
      maskedSample: "[REDACTED_PASSWORD]",
    } as const;

    // Case 1: HTTPS-terminated loopback plaintext forwarding -> low severity & lower priorityScore
    const loopbackRun = createMockDb();
    const loopbackEvent = makeEvent({
      host: "tbtparent.me",
      method: "POST",
      rawPath: "/flowcraft/api/v1/auth/login",
      normalizedPath: "/flowcraft/api/v1/auth/login",
      authType: "none",
      plaintextHttp: { scope: "loopback", destinationPort: 3218 },
      findings: [passwordFinding],
      ephemeralRaw: {
        requestHeaders: {
          "X-Forwarded-Proto": "https",
          Origin: "https://tbtparent.me",
          Referer: "https://tbtparent.me/login",
        },
      },
    });
    await ingestEvents([loopbackEvent, loopbackEvent], {
      db: loopbackRun.db,
      windowStore: new SlidingWindowStore(),
      sniffTraffic: true,
    });
    const loopbackRule = loopbackRun.store.riskRules.find(
      (r) => r.code === "CLEARTEXT_PASSWORD_TRANSPORT"
    )!;
    const loopbackFact = loopbackRun.store.riskFacts.find(
      (f) => f.ruleId === loopbackRule.id
    )!;
    expect(loopbackFact).toMatchObject({
      severity: "low",
      status: "open",
      occurrenceCount: 2,
      title: `${LOOPBACK_CLEARTEXT_PASSWORD_TITLE_PREFIX} (POST /flowcraft/api/v1/auth/login)`,
    });

    // Case 2: Cross-host / non-loopback plaintext HTTP -> high severity & higher priorityScore
    const publicRun = createMockDb();
    await ingestEvents(
      [
        makeEvent({
          host: "tbtparent.me",
          method: "POST",
          rawPath: "/flowcraft/api/v1/auth/login",
          normalizedPath: "/flowcraft/api/v1/auth/login",
          authType: "none",
          plaintextHttp: { scope: "non_loopback", destinationPort: 80 },
          findings: [passwordFinding],
        }),
      ],
      { db: publicRun.db, windowStore: new SlidingWindowStore(), sniffTraffic: true }
    );
    const publicRule = publicRun.store.riskRules.find(
      (r) => r.code === "CLEARTEXT_PASSWORD_TRANSPORT"
    )!;
    const publicFact = publicRun.store.riskFacts.find((f) => f.ruleId === publicRule.id)!;
    expect(publicFact).toMatchObject({
      severity: "high",
      status: "open",
      title: "登录凭据经过明文 HTTP 链路 (POST /flowcraft/api/v1/auth/login)",
    });
    expect(Number(loopbackFact.priorityScore)).toBeLessThan(Number(publicFact.priorityScore) - 20);

    // Case 3: Loopback hop with explicit external http:// Origin / X-Forwarded-Proto: http stays high
    const externalHttpRun = createMockDb();
    await ingestEvents(
      [
        makeEvent({
          host: "tbtparent.me",
          method: "POST",
          rawPath: "/flowcraft/api/v1/auth/login",
          normalizedPath: "/flowcraft/api/v1/auth/login",
          authType: "none",
          plaintextHttp: { scope: "loopback", destinationPort: 3218 },
          findings: [passwordFinding],
          ephemeralRaw: {
            requestHeaders: {
              "X-Forwarded-Proto": "http",
              Origin: "http://tbtparent.me",
            },
          },
        }),
      ],
      { db: externalHttpRun.db, windowStore: new SlidingWindowStore(), sniffTraffic: true }
    );
    const externalRule = externalHttpRun.store.riskRules.find(
      (r) => r.code === "CLEARTEXT_PASSWORD_TRANSPORT"
    )!;
    const externalFact = externalHttpRun.store.riskFacts.find(
      (f) => f.ruleId === externalRule.id
    )!;
    expect(externalFact).toMatchObject({
      severity: "high",
      title: "登录凭据经过明文 HTTP 链路 (POST /flowcraft/api/v1/auth/login)",
    });

    // Case 4: Upgrading low loopback fact to high when non-loopback plaintext hit arrives later,
    // and preserving high when a loopback hit follows
    await ingestEvents(
      [
        makeEvent({
          host: "tbtparent.me",
          method: "POST",
          rawPath: "/flowcraft/api/v1/auth/login",
          normalizedPath: "/flowcraft/api/v1/auth/login",
          authType: "none",
          plaintextHttp: { scope: "non_loopback", destinationPort: 80 },
          findings: [passwordFinding],
        }),
      ],
      { db: loopbackRun.db, windowStore: new SlidingWindowStore(), sniffTraffic: true }
    );
    expect(loopbackFact.severity).toBe("high");
    expect(loopbackFact.title).toBe(
      "登录凭据经过明文 HTTP 链路 (POST /flowcraft/api/v1/auth/login)"
    );
    await ingestEvents([loopbackEvent], {
      db: loopbackRun.db,
      windowStore: new SlidingWindowStore(),
      sniffTraffic: true,
    });
    expect(loopbackFact.severity).toBe("high");
  });

  it("validates refine_auth_jwt_and_loopback_password_severity migration SQL is idempotent, reversible, and has zero DELETE/TRUNCATE", () => {
    const sql = readFileSync(
      path.resolve(
        process.cwd(),
        "prisma/migrations/20261208105000_refine_auth_jwt_and_loopback_password_severity/migration.sql"
      ),
      "utf8"
    );
    expect(sql).not.toMatch(/\bDELETE\s+FROM\b/i);
    expect(sql).not.toMatch(/\bTRUNCATE\b/i);
    for (const marker of [
      "UNAUTH_SENSITIVE_PLAINTEXT",
      "benign_auth_jwt_issuance",
      "ARRAY['jwt']::text[]",
      "NOT LIKE '%校验缺失%'",
      "NOT LIKE '%已部署%'",
      "CLEARTEXT_PASSWORD_TRANSPORT",
      "loopback_http",
      "non_loopback",
      'LEAST("priorityScore", 28)',
      "登录密码经 HTTPS 后本机回环明文转发（建议前端加密加固）",
    ]) {
      expect(sql).toContain(marker);
    }
  });

  it("classifies benign auth credential shadow flows strictly by auth path and direction/dataType", () => {
    expect(
      isBenignAuthCredentialShadowFlow("/flowcraft/api/v1/auth/login", [
        { direction: "request_body", dataType: "password" },
        { direction: "response_body", dataType: "jwt" },
      ])
    ).toBe(true);
    expect(
      isBenignAuthCredentialShadowFlow("/flowcraft/api/v1/auth/login", [
        { direction: "request_body", dataType: "password" },
      ])
    ).toBe(true);
    expect(
      isBenignAuthCredentialShadowFlow("/flowcraft/api/v1/auth/login", [
        { direction: "response_body", dataType: "jwt" },
      ])
    ).toBe(true);
    expect(isBenignAuthCredentialShadowFlow("/flowcraft/api/v1/auth/login", [])).toBe(false);

    // Reject extra sensitive data types or unsafe directions
    expect(
      isBenignAuthCredentialShadowFlow("/flowcraft/api/v1/auth/login", [
        { direction: "request_body", dataType: "password" },
        { direction: "response_body", dataType: "jwt" },
        { direction: "response_body", dataType: "cn_phone" },
      ])
    ).toBe(false);
    expect(
      isBenignAuthCredentialShadowFlow("/flowcraft/api/v1/auth/login", [
        { direction: "query", dataType: "password" },
      ])
    ).toBe(false);
    expect(
      isBenignAuthCredentialShadowFlow("/flowcraft/api/v1/auth/login", [
        { direction: "response_body", dataType: "password" },
      ])
    ).toBe(false);
    expect(
      isBenignAuthCredentialShadowFlow("/flowcraft/api/v1/auth/login", [
        { direction: "response_body", dataType: "aliyun_ak" },
      ])
    ).toBe(false);

    // Reject non-login endpoints
    expect(
      isBenignAuthCredentialShadowFlow("/api/v1/users", [
        { direction: "request_body", dataType: "password" },
        { direction: "response_body", dataType: "jwt" },
      ])
    ).toBe(false);
  });

  it("deduplicates SHADOW_API_SENSITIVE_FLOW for loopback plaintext login credential flow while still triggering on extra PII leak", async () => {
    const passwordFinding = {
      direction: "request_body",
      jsonPath: "$.password",
      dataType: "password",
      level: "L4",
      matchedCount: 1,
      maskedSample: "[REDACTED_PASSWORD]",
    } as const;
    const jwtFinding = {
      direction: "response_body",
      jsonPath: "$.data.accessToken",
      dataType: "jwt",
      level: "L4",
      matchedCount: 1,
      maskedSample: "eyJ***",
    } as const;
    const phoneFinding = {
      direction: "response_body",
      jsonPath: "$.data.user.phone",
      dataType: "cn_phone",
      level: "L3",
      matchedCount: 1,
      maskedSample: "138****5678",
    } as const;

    // 1. Loopback plaintext POST /flowcraft/api/v1/auth/login with request_body:password + response_body:jwt
    //    -> only 1 low CLEARTEXT_PASSWORD_TRANSPORT fact, no duplicate high SHADOW_API_SENSITIVE_FLOW
    const dedupRun = createMockDb();
    await ingestEvents(
      [
        makeEvent({
          host: "tbtparent.me",
          method: "POST",
          rawPath: "/flowcraft/api/v1/auth/login",
          normalizedPath: "/flowcraft/api/v1/auth/login",
          authType: "none",
          plaintextHttp: { scope: "loopback", destinationPort: 3218 },
          findings: [passwordFinding, jwtFinding],
          ephemeralRaw: {
            requestHeaders: {
              "X-Forwarded-Proto": "https",
              Origin: "https://tbtparent.me",
              Referer: "https://tbtparent.me/login",
            },
          },
        }),
      ],
      { db: dedupRun.db, windowStore: new SlidingWindowStore(), sniffTraffic: true }
    );
    const dedupCodes = dedupRun.store.riskFacts.map(
      (f) => dedupRun.store.riskRules.find((r) => r.id === f.ruleId)?.code
    );
    expect(dedupCodes).toEqual(["CLEARTEXT_PASSWORD_TRANSPORT"]);
    expect(dedupRun.store.riskFacts).toHaveLength(1);
    expect(dedupRun.store.riskFacts[0]?.severity).toBe("low");

    // 2. Same login endpoint leaking extra cn_phone in response_body still triggers SHADOW_API_SENSITIVE_FLOW
    const leakRun = createMockDb();
    await ingestEvents(
      [
        makeEvent({
          host: "tbtparent.me",
          method: "POST",
          rawPath: "/flowcraft/api/v1/auth/login",
          normalizedPath: "/flowcraft/api/v1/auth/login",
          authType: "none",
          plaintextHttp: { scope: "loopback", destinationPort: 3218 },
          findings: [passwordFinding, jwtFinding, phoneFinding],
          ephemeralRaw: {
            requestHeaders: {
              "X-Forwarded-Proto": "https",
              Origin: "https://tbtparent.me",
              Referer: "https://tbtparent.me/login",
            },
          },
        }),
      ],
      { db: leakRun.db, windowStore: new SlidingWindowStore(), sniffTraffic: true }
    );
    const leakCodes = new Set(
      leakRun.store.riskFacts.map(
        (f) => leakRun.store.riskRules.find((r) => r.id === f.ruleId)?.code
      )
    );
    expect(leakCodes.has("CLEARTEXT_PASSWORD_TRANSPORT")).toBe(true);
    expect(leakCodes.has("SHADOW_API_SENSITIVE_FLOW")).toBe(true);
    expect(leakCodes.has("UNAUTH_SENSITIVE_PLAINTEXT")).toBe(true);
  });

  it("validates dedup_shadow_login_credential_flow migration SQL has zero DELETE/TRUNCATE and uses reversible superseded update", () => {
    const sql = readFileSync(
      path.resolve(
        process.cwd(),
        "prisma/migrations/20261208110500_dedup_shadow_login_credential_flow/migration.sql"
      ),
      "utf8"
    );
    expect(sql).not.toMatch(/\bDELETE\s+FROM\b/i);
    expect(sql).not.toMatch(/\bTRUNCATE\b/i);
    for (const marker of [
      "SHADOW_API_SENSITIVE_FLOW",
      "superseded_by_auth_transport_fact",
      '"supersededByFactId"',
      "ARRAY['password', 'jwt']::text[]",
      "CLEARTEXT_PASSWORD_TRANSPORT",
      "WEAK_PASSWORD_LOGIN",
      "status IN ('open', 'reopened', 'observing')",
    ]) {
      expect(sql).toContain(marker);
    }
  });
});
