import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { PrismaClient } from "@prisma/client";
import {
  EphemeralVault,
  decryptRawPayload,
  encryptRawPayload,
  ephemeralVault,
  getBatchPersistentRawEvidenceStatus,
  getPersistentRawEvidenceStatus,
  getVaultTtlDays,
  revealBatchPersistentRawEvidence,
  revealPersistentRawEvidence,
  shredPersistentRawEvidence,
  storePersistentRawEvidence,
} from "../ephemeral-vault";
import { parseNucleiJsonl } from "../active-probes";
import { SlidingWindowStore, ingestEvents } from "../ingest";
import { EphemeralRawSchema, type IngestEvent } from "../protocol";

interface MockStore {
  assets: Array<Record<string, unknown>>;
  endpoints: Array<Record<string, unknown>>;
  sensitiveFields: Array<Record<string, unknown>>;
  riskRules: Array<Record<string, unknown>>;
  riskFacts: Array<Record<string, unknown>>;
  factEvidences: Array<Record<string, unknown>>;
  evidenceVaults: Array<Record<string, unknown>>;
  graphEdges: Array<Record<string, unknown>>;
  whitelists: Array<Record<string, unknown>>;
}

function createMockDb(): { db: PrismaClient; store: MockStore } {
  let seq = 0;
  const nextId = (prefix: string) => `${prefix}_${++seq}`;

  const store: MockStore = {
    assets: [],
    endpoints: [],
    sensitiveFields: [],
    riskRules: [],
    riskFacts: [],
    factEvidences: [],
    evidenceVaults: [],
    graphEdges: [],
    whitelists: [],
  };

  const mock = {
    asset: {
      findUnique: async ({ where }: { where: { host?: string; id?: string } }) =>
        store.assets.find((a) => (where.host ? a.host === where.host : a.id === where.id)) ?? null,
      create: async ({ data }: { data: Record<string, unknown> }) => {
        const rec = { id: nextId("asset"), serviceName: null, owner: null, tags: [], ...data };
        store.assets.push(rec);
        return rec;
      },
      update: async ({ where, data }: { where: { id: string }; data: Record<string, unknown> }) => {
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
          const k = where.assetId_method_normalizedPath_observedPort;
          return (
            store.endpoints.find(
              (e) =>
                e.assetId === k.assetId &&
                e.method === k.method &&
                e.normalizedPath === k.normalizedPath &&
                e.observedPort === k.observedPort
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
      update: async ({ where, data }: { where: { id: string }; data: Record<string, unknown> }) => {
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
      update: async ({ where, data }: { where: { id: string }; data: Record<string, unknown> }) => {
        const rec = store.sensitiveFields.find((f) => f.id === where.id);
        if (!rec) throw new Error("SensitiveField not found");
        Object.assign(rec, data);
        return rec;
      },
    },
    riskRule: {
      findMany: async () => [...store.riskRules],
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
        const rec = { id: nextId("rule"), ...create };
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
        const rec = { id: nextId("fact"), assignee: null, resolutionNote: null, ...data };
        store.riskFacts.push(rec);
        return rec;
      },
      update: async ({ where, data }: { where: { id: string }; data: Record<string, unknown> }) => {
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
          .sort((a, b) => (b.occurredAt as Date).getTime() - (a.occurredAt as Date).getTime()),
      deleteMany: async ({ where }: { where: { id: { in: string[] } } }) => {
        const toDelete = new Set(where.id.in);
        const before = store.factEvidences.length;
        store.factEvidences = store.factEvidences.filter((e) => !toDelete.has(e.id as string));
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
          const weightUpdate = update.weight as { increment?: number } | undefined;
          if (weightUpdate?.increment) {
            existing.weight = (existing.weight as number) + weightUpdate.increment;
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
      findMany: async () => [...store.whitelists],
    },
    evidenceVault: {
      upsert: async ({
        where,
        create,
        update,
      }: {
        where: { evidenceId: string };
        create: Record<string, unknown>;
        update: Record<string, unknown>;
      }) => {
        const existing = store.evidenceVaults.find((v) => v.evidenceId === where.evidenceId);
        if (existing) {
          Object.assign(existing, update, { updatedAt: new Date() });
          return existing;
        }
        const now = new Date();
        const rec = { id: nextId("vault"), createdAt: now, updatedAt: now, ...create };
        store.evidenceVaults.push(rec);
        return rec;
      },
      findUnique: async ({ where }: { where: { evidenceId: string } }) =>
        store.evidenceVaults.find((v) => v.evidenceId === where.evidenceId) ?? null,
      findMany: async ({
        where,
      }: {
        where?: { evidenceId?: { in: string[] } };
      }) => {
        const ids = where?.evidenceId?.in ? new Set(where.evidenceId.in) : null;
        return store.evidenceVaults.filter((v) => !ids || ids.has(v.evidenceId as string));
      },
      deleteMany: async ({ where }: { where: { evidenceId: string } }) => {
        const before = store.evidenceVaults.length;
        store.evidenceVaults = store.evidenceVaults.filter(
          (v) => v.evidenceId !== where.evidenceId
        );
        return { count: before - store.evidenceVaults.length };
      },
    },
  };

  return { db: mock as unknown as PrismaClient, store };
}

describe("ephemeral-vault.ts", () => {
  beforeEach(() => {
    ephemeralVault.clear();
  });

  afterEach(() => {
    vi.useRealTimers();
    ephemeralVault.clear();
  });

  it("encrypts in memory and supports put, has, and get round-trip", () => {
    const vault = new EphemeralVault({ ttlMs: 60_000, maxEntries: 10 });
    const reqSnippet = JSON.stringify({ query: "phone=13800138000" });
    const resSnippet = JSON.stringify({ phone: "13800138000", idCard: "110101199003074514" });

    expect(vault.has("ev_1")).toBe(false);
    expect(vault.get("ev_1")).toBeNull();

    vault.put("ev_1", {
      requestSnippet: reqSnippet,
      responseSnippet: resSnippet,
    });

    expect(vault.has("ev_1")).toBe(true);
    expect(vault.size).toBe(1);

    const entry = vault.get("ev_1");
    expect(entry).not.toBeNull();
    expect(entry?.requestSnippet).toBe(reqSnippet);
    expect(entry?.responseSnippet).toBe(resSnippet);
    expect(Number.isNaN(Date.parse(entry?.expiresAt ?? ""))).toBe(false);
  });

  it("expires entries automatically after TTL and returns null", () => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date("2026-12-06T12:00:00.000Z"));

    const vault = new EphemeralVault({ ttlMs: 5_000 });
    vault.put("ev_ttl", {
      requestSnippet: "GET /api/users?phone=13912345678",
      responseSnippet: '{"phone":"13912345678"}',
    });

    expect(vault.has("ev_ttl")).toBe(true);
    expect(vault.get("ev_ttl")?.responseSnippet).toBe('{"phone":"13912345678"}');

    vi.advanceTimersByTime(4_999);
    expect(vault.has("ev_ttl")).toBe(true);

    vi.advanceTimersByTime(1);
    expect(vault.has("ev_ttl")).toBe(false);
    expect(vault.get("ev_ttl")).toBeNull();
    expect(vault.size).toBe(0);
  });

  it("supports delete, clear, and bounded maxEntries eviction", () => {
    const vault = new EphemeralVault({ ttlMs: 60_000, maxEntries: 2 });

    vault.put("ev_a", { responseSnippet: "secret-a" });
    vault.put("ev_b", { responseSnippet: "secret-b" });
    expect(vault.size).toBe(2);

    // Inserting a 3rd entry evicts oldest (ev_a)
    vault.put("ev_c", { responseSnippet: "secret-c" });
    expect(vault.has("ev_a")).toBe(false);
    expect(vault.has("ev_b")).toBe(true);
    expect(vault.has("ev_c")).toBe(true);

    expect(vault.delete("ev_b")).toBe(true);
    expect(vault.delete("ev_b")).toBe(false);
    expect(vault.has("ev_b")).toBe(false);
    expect(vault.get("ev_b")).toBeNull();

    vault.clear();
    expect(vault.size).toBe(0);
    expect(vault.get("ev_c")).toBeNull();
  });

  it("persists full ephemeralRaw snapshots for all domains regardless of OCULA_INGEST_RAW_HOST and respects OCULA_VAULT_TTL_DAYS", async () => {
    vi.stubEnv("OCULA_INGEST_RAW_HOST", "tbtparent.me");
    vi.stubEnv("OCULA_VAULT_TTL_DAYS", "30");
    try {
      const { db, store } = createMockDb();
      const windowStore = new SlidingWindowStore();
      const largeBody = JSON.stringify({
        idCard: "110101199003074514",
        payload: "X".repeat(20_000),
      });
      const event = {
        occurredAt: new Date().toISOString(),
        method: "GET", rawPath: "/fixture?debug=1", normalizedPath: "/fixture",
        statusCode: 200, authType: "none", responseBytes: largeBody.length,
        sourceIp: "192.0.2.10", actorHash: "fixture-multi-domain", idTokenSample: null,
        findings: [{
          direction: "response_body", jsonPath: "$.idCard", dataType: "china_id_card",
          level: "L4", matchedCount: 1, maskedSample: "[REDACTED_ID_CARD]",
        }],
        securitySignals: [],
        maskedRequest: { queryKeys: ["debug"], headerKeys: ["authorization", "cookie"], maskedQuery: "debug=1", contentType: "" },
        maskedResponseSnippet: '{"idCard":"[REDACTED_ID_CARD]"}',
        requestKeys: [],
        responseKeys: ["$.idCard"],
        ephemeralRaw: {
          requestLine: "GET /fixture?debug=1 HTTP/1.1",
          requestHeaders: {
            Authorization: "Bearer FullRawToken123",
            Cookie: "session_id=raw_cookie_xyz",
          },
          queryString: "debug=1",
          responseStatus: 200,
          responseHeaders: {
            "content-type": "application/json",
            "set-cookie": "sid=resp_cookie_999; HttpOnly",
          },
          responseBody: largeBody,
          truncated: false,
        },
      } satisfies Omit<IngestEvent, "host">;

      await ingestEvents(
        ["www.counttech.cloud", "tbtparent.me:443", "other.example"].map((host) => ({ ...event, host })),
        { db, windowStore }
      );

      expect(store.factEvidences.length).toBeGreaterThanOrEqual(3);
      expect(store.evidenceVaults.length).toBe(store.factEvidences.length);

      const hostsStored = new Set(
        store.factEvidences.map((ev) => {
          const fact = store.riskFacts.find((item) => item.id === ev.factId);
          return store.assets.find((item) => item.id === fact?.assetId)?.host;
        })
      );
      expect(hostsStored.has("www.counttech.cloud")).toBe(true);
      expect(hostsStored.has("tbtparent.me")).toBe(true);
      expect(hostsStored.has("other.example")).toBe(true);

      for (const vault of store.evidenceVaults) {
        const duration = (vault.expiresAt as Date).getTime() - (vault.createdAt as Date).getTime();
        expect(Math.round(duration / 86_400_000)).toBe(30);
        expect(vault.ciphertext).not.toContain("110101199003074514");
        expect(vault.ciphertext).not.toContain("FullRawToken123");
      }

      // Batch reveal returns full structured packet across all domains without masking
      ephemeralVault.clear();
      const allIds = store.factEvidences.map((e) => e.id as string);
      const revealedMap = await revealBatchPersistentRawEvidence(allIds, db);
      expect(revealedMap.size).toBe(allIds.length);
      const firstRevealed = revealedMap.get(allIds[0]);
      expect(firstRevealed?.storage).toBe("database_encrypted");
      expect(firstRevealed?.raw.requestLine).toBe("GET /fixture?debug=1 HTTP/1.1");
      expect(firstRevealed?.raw.requestHeaders?.Authorization).toBe("Bearer FullRawToken123");
      expect(firstRevealed?.raw.requestHeaders?.Cookie).toBe("session_id=raw_cookie_xyz");
      expect(firstRevealed?.raw.responseStatus).toBe(200);
      expect(firstRevealed?.raw.responseHeaders?.["set-cookie"]).toBe("sid=resp_cookie_999; HttpOnly");
      expect(firstRevealed?.raw.responseBody).toBe(largeBody);
      expect(firstRevealed?.raw.truncated).toBe(false);
    } finally {
      vi.unstubAllEnvs();
    }
  });

  it("persists full plaintext login credential packets in EvidenceVault while keeping FactEvidence masked", async () => {
    const { db, store } = createMockDb();
    const syntheticCredential = "Fixture-Only!LongPassword";
    const loginBody = JSON.stringify({ username: "admin", password: syntheticCredential });
    await ingestEvents([{
      occurredAt: new Date().toISOString(), host: "www.counttech.cloud", method: "POST",
      rawPath: "/surveys/api/auth/login", normalizedPath: "/surveys/api/auth/login",
      statusCode: 200, authType: "none", responseBytes: 64,
      sourceIp: "192.0.2.10", actorHash: "fixture-credential-submission",
      findings: [{
        direction: "response_body", jsonPath: "$.idCard", dataType: "china_id_card",
        level: "L4", matchedCount: 1, maskedSample: "[REDACTED_ID_CARD]",
      }],
      securitySignals: [],
      maskedRequest: { queryKeys: [], headerKeys: ["authorization", "cookie"], maskedQuery: "", contentType: "application/json" },
      maskedResponseSnippet: '{"idCard":"[REDACTED_ID_CARD]"}',
      requestKeys: ["$.password"],
      responseKeys: ["$.idCard"],
      ephemeralRaw: {
        requestLine: "POST /surveys/api/auth/login HTTP/1.1",
        requestHeaders: {
          Authorization: "Basic YWRtaW46c2VjcmV0",
          Cookie: "login_csrf=abc123",
          "Content-Type": "application/json",
        },
        requestBody: loginBody,
        responseStatus: 200,
        responseHeaders: {
          "Set-Cookie": "sid=auth_session_token; HttpOnly",
        },
        responseBody: '{"ok":true,"idCard":"110101199003074514"}',
      },
    }], { db, windowStore: new SlidingWindowStore() });

    expect(store.factEvidences.length).toBeGreaterThan(0);
    expect(store.evidenceVaults.length).toBe(store.factEvidences.length);

    for (const ev of store.factEvidences) {
      expect(JSON.stringify(ev)).not.toContain(syntheticCredential);
    }
    const revealed = await revealPersistentRawEvidence(store.factEvidences[0].id as string, db);
    expect(revealed?.storage).toBe("database_encrypted");
    expect(revealed?.raw.requestBody).toBe(loginBody);
    expect(revealed?.raw.requestHeaders?.Authorization).toBe("Basic YWRtaW46c2VjcmV0");
    expect(revealed?.raw.requestHeaders?.Cookie).toBe("login_csrf=abc123");
    expect(revealed?.raw.responseHeaders?.["Set-Cookie"]).toBe("sid=auth_session_token; HttpOnly");
  });

  it("keeps database FactEvidence 100% plaintext-free while ephemeralVault holds raw snippets during ingestEvents", async () => {
    const { db, store } = createMockDb();
    const windowStore = new SlidingWindowStore();

    const rawPhone = "13987654321";
    const rawIdCard = "110101199003074514";
    const rawPassword = "PlaintextDbPassword!99";
    const rawRequestSnippet = JSON.stringify({
      method: "GET",
      path: "/api/v1/users/export",
      query: `phone=${rawPhone}&password=${rawPassword}`,
    });
    const rawResponseSnippet = JSON.stringify({
      phone: rawPhone,
      idCard: rawIdCard,
      password: rawPassword,
    });

    const event: IngestEvent = {
      occurredAt: "2026-12-06T12:10:00.000Z",
      host: "api.vault-test.local",
      method: "GET",
      rawPath: "/api/v1/users/export",
      normalizedPath: "/api/v1/users/export",
      statusCode: 200,
      authType: "none",
      sourceIp: "10.0.0.8",
      actorHash: "act_vault_test",
      responseBytes: 256,
      idTokenSample: null,
      findings: [
        {
          direction: "response_body",
          jsonPath: "$.idCard",
          dataType: "china_id_card",
          level: "L4",
          matchedCount: 1,
          maskedSample: "110*************14",
        },
        {
          direction: "response_body",
          jsonPath: "$.phone",
          dataType: "cn_phone",
          level: "L3",
          matchedCount: 1,
          maskedSample: "139****4321",
        },
      ],
      securitySignals: [],
      maskedRequest: {
        queryKeys: ["phone", "password"],
        headerKeys: [],
        maskedQuery: `phone=${rawPhone}&password=${rawPassword}`,
        contentType: "application/json",
      },
      maskedResponseSnippet: rawResponseSnippet,
      requestKeys: ["$.query.phone"],
      responseKeys: ["$.phone", "$.idCard"],
      ephemeralRaw: {
        requestSnippet: rawRequestSnippet,
        responseSnippet: rawResponseSnippet,
      },
    };

    const res = await ingestEvents([event], { db, windowStore, agentId: "agent_vault" });
    expect(res.evidencesCreated).toBeGreaterThan(0);
    expect(store.factEvidences.length).toBeGreaterThan(0);

    for (const ev of store.factEvidences) {
      const serializedDbEvidence = JSON.stringify(ev);
      expect(serializedDbEvidence).not.toContain(rawPhone);
      expect(serializedDbEvidence).not.toContain(rawIdCard);
      expect(serializedDbEvidence).not.toContain(rawPassword);

      const evId = ev.id as string;
      expect(ephemeralVault.has(evId)).toBe(true);
      const revealed = ephemeralVault.get(evId);
      expect(revealed).not.toBeNull();
      expect(revealed?.requestSnippet).toBe(rawRequestSnippet);
      expect(revealed?.responseSnippet).toBe(rawResponseSnippet);
      expect(revealed?.responseSnippet).toContain(rawPhone);
      expect(revealed?.responseSnippet).toContain(rawIdCard);
      expect(revealed?.responseSnippet).toContain(rawPassword);
    }

    // Verify PrismaIngestStore also persisted encrypted ciphertext into EvidenceVault
    expect(store.evidenceVaults.length).toBe(store.factEvidences.length);
    for (const vaultRow of store.evidenceVaults) {
      const serializedVault = JSON.stringify(vaultRow);
      expect(serializedVault).not.toContain(rawPhone);
      expect(serializedVault).not.toContain(rawIdCard);
      expect(serializedVault).not.toContain(rawPassword);
    }

    // Simulate process restart (clear in-memory vault) and confirm persistent DB decryption still works
    ephemeralVault.clear();
    const firstEvId = store.factEvidences[0].id as string;
    expect(ephemeralVault.has(firstEvId)).toBe(false);
    const revealedAfterRestart = await revealPersistentRawEvidence(firstEvId, db);
    expect(revealedAfterRestart).not.toBeNull();
    expect(revealedAfterRestart?.storage).toBe("database_encrypted");
    expect(revealedAfterRestart?.raw.requestSnippet).toBe(rawRequestSnippet);
    expect(revealedAfterRestart?.raw.responseSnippet).toBe(rawResponseSnippet);
  });

  it("encryptRawPayload and decryptRawPayload use deterministic key derivation across restarts and reject tampered authTag", () => {
    const secret = "persistent-vault-test-secret-key";
    const payload = {
      requestHeaders: {
        Authorization: "Bearer SuperSecretToken999",
        "User-Agent": "Ocula-Test/1.0",
      },
      queryString: "phone=13800138000&pwd=SuperSecretPassword",
      responseHeaders: {
        "content-type": "application/json",
      },
      responseBody: JSON.stringify({
        phone: "13800138000",
        secret: "SuperSecretValue",
      }),
      requestSnippet: "GET /api/users?phone=13800138000",
      responseSnippet: '{"phone":"13800138000","secret":"SuperSecret"}',
    };

    const blob1 = encryptRawPayload(payload, secret);
    const blob2 = encryptRawPayload(payload, secret);

    expect(blob1.algorithm).toBe("aes-256-gcm");
    expect(blob1.byteLength).toBeGreaterThan(0);
    // Distinct random IVs per encryption
    expect(blob1.iv).not.toBe(blob2.iv);
    expect(blob1.ciphertext).not.toBe(blob2.ciphertext);

    // Ciphertext must NEVER contain original plaintext substrings
    const serializedBlob = JSON.stringify(blob1);
    expect(serializedBlob).not.toContain("13800138000");
    expect(serializedBlob).not.toContain("SuperSecret");

    // Simulate a fresh restart decrypting with the same secret
    const decrypted = decryptRawPayload(blob1, secret);
    expect(decrypted).toEqual(payload);

    // Tampering authTag must fail authentication
    const tamperedAuthTag = Buffer.from(blob1.authTag, "base64");
    tamperedAuthTag[0] ^= 0xff;
    expect(() =>
      decryptRawPayload(
        {
          iv: blob1.iv,
          authTag: tamperedAuthTag.toString("base64"),
          ciphertext: blob1.ciphertext,
        },
        secret
      )
    ).toThrow();

    // Wrong key must also fail
    expect(() => decryptRawPayload(blob1, "wrong-secret-key")).toThrow();

    // Oversized fields (> 128 KB) are truncated to 131,072 chars, while > 16 KB bodies round-trip lossless
    const medium24Kb = "B".repeat(24_576);
    const fullPacket = EphemeralRawSchema.parse({
      requestLine: "POST /api/login?next=/dashboard HTTP/1.1",
      requestHeaders: {
        Authorization: "Bearer FullUnmaskedJwt.Payload.Sig",
        Cookie: "session=full_raw_cookie_value",
      },
      queryString: "next=/dashboard",
      requestBody: JSON.stringify({ username: "root", password: "RawLoginPassword!2026" }),
      responseStatus: 200,
      responseHeaders: {
        "Set-Cookie": "sid=server_raw_cookie; Path=/; HttpOnly",
        "Content-Type": "application/json",
      },
      responseBody: medium24Kb,
      truncated: false,
    });
    const fullBlob = encryptRawPayload(fullPacket, secret);
    const fullDecrypted = decryptRawPayload(fullBlob, secret);
    expect(fullDecrypted).toEqual(fullPacket);
    expect(fullDecrypted.responseBody?.length).toBe(24_576);

    const huge = "A".repeat(150_000);
    const hugeBlob = encryptRawPayload({ responseBody: huge }, secret);
    const hugeDecrypted = decryptRawPayload(hugeBlob, secret);
    expect(hugeDecrypted.responseBody?.length).toBe(131_072);
  });

  it("getVaultTtlDays defaults to 30 days and supports 0 for permanent retention", () => {
    const prev = process.env.OCULA_VAULT_TTL_DAYS;
    try {
      delete process.env.OCULA_VAULT_TTL_DAYS;
      expect(getVaultTtlDays()).toBe(30);

      process.env.OCULA_VAULT_TTL_DAYS = "0";
      expect(getVaultTtlDays()).toBe(0);

      process.env.OCULA_VAULT_TTL_DAYS = "7";
      expect(getVaultTtlDays()).toBe(7);

      process.env.OCULA_VAULT_TTL_DAYS = "-5";
      expect(getVaultTtlDays()).toBe(30);

      process.env.OCULA_VAULT_TTL_DAYS = "not-a-number";
      expect(getVaultTtlDays()).toBe(30);
    } finally {
      if (prev === undefined) delete process.env.OCULA_VAULT_TTL_DAYS;
      else process.env.OCULA_VAULT_TTL_DAYS = prev;
    }
  });

  it("supports persistent DB store, batch status filtering, restart-safe reveal, and shredding", async () => {
    const prevTtl = process.env.OCULA_VAULT_TTL_DAYS;
    try {
      const { db, store } = createMockDb();

      // Store with permanent retention (TTL = 0 -> expiresAt = null)
      process.env.OCULA_VAULT_TTL_DAYS = "0";
      await storePersistentRawEvidence(
        "ev_perm",
        {
          requestSnippet: "GET /.env",
          responseBody: "DB_PASSWORD=SuperSecret123",
        },
        db
      );

      const permStatus = await getPersistentRawEvidenceStatus("ev_perm", db);
      expect(permStatus).toEqual({
        available: true,
        expiresAt: null,
        storage: "database_encrypted",
      });

      // Store another record and manually expire it
      process.env.OCULA_VAULT_TTL_DAYS = "30";
      await storePersistentRawEvidence(
        "ev_expired",
        { responseBody: "phone=13800138000" },
        db
      );
      const expiredRow = store.evidenceVaults.find((v) => v.evidenceId === "ev_expired");
      if (expiredRow) {
        expiredRow.expiresAt = new Date(Date.now() - 10_000);
      }

      // Batch status filters out expired entries automatically
      const batch = await getBatchPersistentRawEvidenceStatus(
        ["ev_perm", "ev_expired", "ev_missing"],
        db
      );
      expect(batch.has("ev_perm")).toBe(true);
      expect(batch.has("ev_expired")).toBe(false);
      expect(batch.has("ev_missing")).toBe(false);

      // Reveal permanent entry from DB
      const revealed = await revealPersistentRawEvidence("ev_perm", db);
      expect(revealed?.storage).toBe("database_encrypted");
      expect(revealed?.expiresAt).toBeNull();
      expect(revealed?.raw.responseBody).toBe("DB_PASSWORD=SuperSecret123");

      // Memory-only fallback works when DB has no record
      ephemeralVault.put("ev_mem_only", { responseSnippet: "memory-only-raw" });
      const memStatus = await getPersistentRawEvidenceStatus("ev_mem_only", db);
      expect(memStatus.available).toBe(true);
      expect(memStatus.storage).toBe("memory");
      const memReveal = await revealPersistentRawEvidence("ev_mem_only", db);
      expect(memReveal?.storage).toBe("memory");
      expect(memReveal?.raw.responseSnippet).toBe("memory-only-raw");

      // Shred removes both DB and memory records
      expect(await shredPersistentRawEvidence("ev_perm", db)).toBe(true);
      expect(await shredPersistentRawEvidence("ev_perm", db)).toBe(false);
      expect(await revealPersistentRawEvidence("ev_perm", db)).toBeNull();
      expect(await shredPersistentRawEvidence("ev_mem_only", db)).toBe(true);
      expect(ephemeralVault.has("ev_mem_only")).toBe(false);
    } finally {
      if (prevTtl === undefined) delete process.env.OCULA_VAULT_TTL_DAYS;
      else process.env.OCULA_VAULT_TTL_DAYS = prevTtl;
    }
  });

  it("populates rawSnapshot on active probe findings while keeping serialized finding masked", () => {
    const sampleLine = JSON.stringify({
      "template-id": "CVE-2025-99999",
      "matched-at": "https://app.example.com/debug?phone=13800138000",
      info: {
        name: "Debug Secret Leak",
        severity: "critical",
        description: "DB_PASSWORD=SuperSecret99",
      },
      "extracted-results": ["13800138000"],
    });

    const findings = parseNucleiJsonl(sampleLine);
    expect(findings).toHaveLength(1);
    const finding = findings[0];

    // Serialized finding remains 100% masked
    const serialized = JSON.stringify(finding);
    expect(serialized).not.toContain("13800138000");
    expect(serialized).not.toContain("SuperSecret99");

    // Non-enumerable rawSnapshot holds raw details for encrypted vault storage
    expect(finding.rawSnapshot).toBeDefined();
    expect(finding.rawSnapshot?.queryString).toBe("phone=13800138000");
    expect(finding.rawSnapshot?.responseBody).toContain("SuperSecret99");
    expect(finding.rawSnapshot?.responseBody).toContain("13800138000");
  });
});
