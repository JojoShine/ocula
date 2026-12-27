import { gzipSync } from "node:zlib";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createSessionToken, generateAgentToken, getAdminCredentials, SESSION_COOKIE_NAME } from "@/lib/auth";

const { mockPrisma, mockIngestEvents } = vi.hoisted(() => ({
  mockPrisma: {
    agentNode: {
      findUnique: vi.fn(),
      update: vi.fn(),
    },
    riskFact: { count: vi.fn(), findMany: vi.fn(), findUnique: vi.fn() },
    $transaction: vi.fn(),
    $queryRaw: vi.fn(),
    asset: { findUnique: vi.fn(), update: vi.fn(), findUniqueOrThrow: vi.fn() },
    attackObservation: { findMany: vi.fn() },
    apiVisit: { findMany: vi.fn() },
    apiEndpoint: { findMany: vi.fn(), updateMany: vi.fn() },
    factEvidence: { findFirst: vi.fn() },
    incident: { findMany: vi.fn() },
    knowledgeLink: { findUnique: vi.fn() },
    evidenceVault: { findUnique: vi.fn(), findMany: vi.fn(), deleteMany: vi.fn() },
    sensitiveField: { findMany: vi.fn() },
    auditLog: {
      create: vi.fn(),
    },
  },
  mockIngestEvents: vi.fn(),
}));

vi.mock("@/lib/prisma", () => ({
  default: mockPrisma,
  prisma: mockPrisma,
}));

vi.mock("@/lib/ingest", () => ({
  ingestEvents: mockIngestEvents,
}));

import { GET as healthGet } from "../health/route";
import { randomBytes } from "node:crypto";
import { loginCode } from "@/lib/login-code.cjs";
import { GET as challengeGet, POST as loginPost } from "../auth/login/route";
import { POST as logoutPost } from "../auth/logout/route";
import { GET as meGet } from "../auth/me/route";
import { POST as ingestBatchPost } from "../ingest/batch/route";
import { POST as heartbeatPost } from "../agents/heartbeat/route";
import { POST as ingestHarPost } from "../ingest/har/route";
import { GET as overviewGet } from "../overview/route";
import { GET as graphGet } from "../graph/route";
import { GET as assetsGet } from "../assets/route";
import { PATCH as patchAsset } from "../assets/[id]/route";
import { GET as factsGet } from "../facts/route";
import { GET as factDetailGet } from "../facts/[id]/route";
import {
  POST as revealPost,
  DELETE as revealDelete,
} from "../facts/[id]/evidences/[evidenceId]/reveal/route";
import { encryptRawPayload } from "@/lib/ephemeral-vault";
import { GET as agentsGet } from "../agents/route";
import { GET as installScriptGet } from "../agents/install.sh/route";
import { GET as agentPackagesGet } from "../agents/packages/route";
import * as windowsPackage from "@/lib/windows-package";
import { GET as rulesGet } from "../rules/route";
import { GET as whitelistsGet } from "../whitelists/route";
import { apiFetch } from "@/lib/ui-types";
import { ACTION_QUEUE_FILTER, ELIGIBLE_FACT_WHERE } from "@/lib/fact-eligibility";

async function verifiedLogin(url: string, credentials = getAdminCredentials()) {
  const secret = randomBytes(32).toString("hex");
  vi.stubEnv("OCULA_SESSION_SECRET", secret);
  const challenge = await challengeGet(new Request(url));
  const cookie = challenge.headers.get("set-cookie")!.split(";")[0];
  const captcha = loginCode(cookie.split("=")[1], secret);
  return loginPost(new Request(url, {
    method: "POST", headers: { "content-type": "application/json", cookie },
    body: JSON.stringify({ ...credentials, captcha }),
  }));
}

describe("Ocula /api/v1 Route Handlers", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mockPrisma.auditLog.create.mockResolvedValue({ id: "audit_1" });
  });

  afterEach(() => {
    vi.unstubAllEnvs();
    vi.unstubAllGlobals();
  });

  it("keeps unreviewed endpoints shadowed when editing a registered asset", async () => {
    const session = createSessionToken(getAdminCredentials().username);
    const asset = { id: "asset_1", status: "registered", endpoints: [{ isShadow: true }] };
    mockPrisma.asset.findUnique.mockResolvedValue(asset);
    mockPrisma.asset.update.mockResolvedValue(asset);
    mockPrisma.$transaction.mockImplementationOnce(run => run(mockPrisma));
    const response = await patchAsset(new Request("http://localhost/api/v1/assets/asset_1", {
      method: "PATCH", headers: { cookie: `${SESSION_COOKIE_NAME}=${session}`, "content-type": "application/json" },
      body: JSON.stringify({ status: "registered", owner: "changed" }),
    }), { params: Promise.resolve({ id: asset.id }) });
    expect(response.status).toBe(200);
    expect(mockPrisma.apiEndpoint.updateMany).not.toHaveBeenCalled();
  });

  it("reveals full login credential packets without 403 and supports shredding", async () => {
    const session = createSessionToken(getAdminCredentials().username);
    const rawPacket = {
      requestLine: "POST /surveys/api/auth/login HTTP/1.1",
      requestHeaders: {
        Authorization: "Basic YWRtaW46U3VwZXJTZWNyZXQ=",
        Cookie: "session=raw_cookie_123",
      },
      requestBody: JSON.stringify({ username: "admin", password: "PlainLoginPass!1" }),
      responseStatus: 200,
      responseHeaders: {
        "Set-Cookie": "auth_sid=raw_resp_cookie; HttpOnly",
      },
      responseBody: JSON.stringify({ ok: true, token: "raw-jwt-token" }),
    };
    const blob = encryptRawPayload(rawPacket);

    mockPrisma.factEvidence.findFirst.mockResolvedValue({
      id: "e1",
      factId: "f1",
    });
    mockPrisma.evidenceVault.findUnique.mockResolvedValue({
      evidenceId: "e1",
      iv: blob.iv,
      authTag: blob.authTag,
      ciphertext: blob.ciphertext,
      expiresAt: null,
    });
    mockPrisma.evidenceVault.deleteMany.mockResolvedValue({ count: 1 });

    const req = new Request("https://console.example.test/api/v1/facts/f1/evidences/e1/reveal", {
      method: "POST",
      headers: { cookie: `${SESSION_COOKIE_NAME}=${session}` },
    });
    const result = await revealPost(req, { params: Promise.resolve({ id: "f1", evidenceId: "e1" }) });
    expect(result.status).toBe(200);
    expect(result.headers.get("cache-control")).toBe("no-store");
    const json = await result.json();
    expect(json.available).toBe(true);
    expect(json.raw).toEqual(rawPacket);
    expect(json.requestSnippet).toContain("POST /surveys/api/auth/login HTTP/1.1");
    expect(json.requestSnippet).toContain("Authorization: Basic YWRtaW46U3VwZXJTZWNyZXQ=");
    expect(json.requestSnippet).toContain("PlainLoginPass!1");
    expect(json.responseSnippet).toContain("HTTP/1.1 200");
    expect(json.responseSnippet).toContain("Set-Cookie: auth_sid=raw_resp_cookie; HttpOnly");

    const delReq = new Request("https://console.example.test/api/v1/facts/f1/evidences/e1/reveal", {
      method: "DELETE",
      headers: { cookie: `${SESSION_COOKIE_NAME}=${session}` },
    });
    const delRes = await revealDelete(delReq, { params: Promise.resolve({ id: "f1", evidenceId: "e1" }) });
    expect(delRes.status).toBe(200);
    await expect(delRes.json()).resolves.toEqual({ shredded: true, removed: true });
  });

  it("keeps masked bodies and encrypted payloads out of the fact timeline even without masked=1", async () => {
    const session = createSessionToken(getAdminCredentials().username);
    mockPrisma.$queryRaw.mockResolvedValue([
      {id:"ev_raw_1",meta:{authClue:"认证请求头"},hasSummary:true},
      {id:"ev_no_raw",meta:{},hasSummary:false},
    ]);
    mockPrisma.knowledgeLink.findUnique.mockResolvedValue(null);
    mockPrisma.riskFact.findUnique.mockResolvedValue({
      id: "fact_raw_1",
      reopenCount: 0,
      status: "open",
      excludedAt: null,
      asset: { id: "asset_1", host: "www.counttech.cloud", inventoryExcluded: false },
      endpoint: {
        id: "ep_1",
        method: "POST",
        normalizedPath: "/api/auth/login",
        sensitiveFields: [],
      },
      rule: { id: "rule_1", code: "UNAUTH_SENSITIVE_PLAINTEXT", name: "Test Rule" },
      evidences: [
        {
          id: "ev_raw_1",
          factId: "fact_raw_1",
          occurredAt: new Date("2026-12-08T00:00:00.000Z"),
          httpStatus: 200,
          authType: "bearer",
          matchedDataTypes: ["password"],
          matchedPaths: ["$.password"],
          matchedCount: 1,
          maskedRequestJson: {},
          maskedResponseSnippet: '{"data":"***"}',
          agent: null,
        },
        {
          id: "ev_no_raw",
          factId: "fact_raw_1",
          occurredAt: new Date("2026-12-07T00:00:00.000Z"),
          httpStatus: 200,
          authType: "bearer",
          matchedDataTypes: ["password"],
          matchedPaths: ["$.password"],
          matchedCount: 1,
          maskedRequestJson: {},
          maskedResponseSnippet: null,
          agent: null,
        },
      ],
      _count: { evidences: 2 },
    });
    mockPrisma.attackObservation.findMany.mockResolvedValue([]);
    mockPrisma.apiVisit.findMany.mockResolvedValue([]);
    mockPrisma.evidenceVault.findMany.mockResolvedValue([{evidenceId:"ev_raw_1",expiresAt:null}]);

    mockPrisma.incident.findMany.mockResolvedValue([{id:"case",stage:"working",businessName:"测试"}]);
    const res = await factDetailGet(
      new Request("https://console.example.test/api/v1/facts/fact_raw_1", {
        headers: { cookie: `${SESSION_COOKIE_NAME}=${session}` },
      }),
      { params: Promise.resolve({ id: "fact_raw_1" }) }
    );

    expect(res.status).toBe(200);
    expect(res.headers.get("cache-control")).toBe("no-store");
    const body = await res.json();
    expect(body.fact.knowledge).toBeNull();
    expect(body.fact.incidents).toEqual([{id:"case",stage:"working",businessName:"测试"}]);
    expect(body.fact.evidences).toHaveLength(2);
    expect(mockPrisma.riskFact.findUnique.mock.calls[0][0].include.evidences.select).not.toHaveProperty("maskedRequestJson");
    expect(mockPrisma.riskFact.findUnique.mock.calls[0][0].include.evidences.select).not.toHaveProperty("maskedResponseSnippet");
    expect(body.fact.evidences[0]).toMatchObject({ephemeralAvailable:true,rawPacket:null,summary:{authClue:"认证请求头"}});
    expect(JSON.stringify(body)).not.toMatch(/maskedRequestJson|maskedResponseSnippet/);
    expect(mockPrisma.evidenceVault.findMany).toHaveBeenCalledTimes(1);
    expect(mockPrisma.evidenceVault.findMany.mock.calls[0][0].select).toEqual({evidenceId:true,expiresAt:true});
    expect(mockPrisma.auditLog.create).not.toHaveBeenCalled();
    const preview = await factDetailGet(
      new Request("https://console.example.test/api/v1/facts/fact_raw_1?masked=1", {
        headers: { cookie: `${SESSION_COOKIE_NAME}=${session}` },
      }),
      { params: Promise.resolve({ id: "fact_raw_1" }) }
    );
    const masked = await preview.json();
    expect(masked.fact.evidences[0]).toMatchObject({ephemeralAvailable:true,businessAvailable:false,rawPacket:null});
    expect(JSON.stringify(masked)).not.toContain("PlaintextPassword999");
    expect(mockPrisma.auditLog.create).not.toHaveBeenCalled();
  });

  it("filters the action queue while preserving historical and unfiltered queries", async () => {
    const session = createSessionToken(getAdminCredentials().username);
    const headers = { cookie: `${SESSION_COOKIE_NAME}=${session}` };
    mockPrisma.riskFact.count.mockResolvedValue(0);
    mockPrisma.riskFact.findMany.mockResolvedValue([]);
    for (const [query, where] of [
      ["?status=active", { AND: [ELIGIBLE_FACT_WHERE, ACTION_QUEUE_FILTER] }],
      ["?status=fixed", { AND: [ELIGIBLE_FACT_WHERE, { status: { in: ["fixed", "mitigated"] } }] }],
      ["", { AND: [ELIGIBLE_FACT_WHERE] }],
    ] as const) {
      const result = await factsGet(new Request(`https://console.example.test/api/v1/facts${query}`, { headers }));
      expect(result.status).toBe(200);
      expect(mockPrisma.riskFact.count).toHaveBeenLastCalledWith({ where });
      expect(mockPrisma.riskFact.findMany).toHaveBeenLastCalledWith(expect.objectContaining({ where }));
    }
  });

  it("filters graph facts to the action queue without dropping the endpoint topology", async () => {
    const session = createSessionToken(getAdminCredentials().username);
    const headers = { cookie: `${SESSION_COOKIE_NAME}=${session}` };
    mockPrisma.apiEndpoint.findMany.mockResolvedValue([]);
    mockPrisma.sensitiveField.findMany.mockResolvedValue([]);
    mockPrisma.riskFact.findMany.mockResolvedValue([]);
    const url = "https://console.example.test/api/v1/graph";

    expect((await graphGet(new Request(`${url}?status=active`, { headers }))).status).toBe(200);
    const active = { AND: [ELIGIBLE_FACT_WHERE, ACTION_QUEUE_FILTER] };
    expect(mockPrisma.apiEndpoint.findMany).toHaveBeenLastCalledWith(expect.objectContaining({
      include: expect.objectContaining({ riskFacts: expect.objectContaining({ where: active }) }),
    }));
    expect(mockPrisma.riskFact.findMany).not.toHaveBeenCalled();

    await graphGet(new Request(`${url}?status=active&dataType=email`, { headers }));
    expect(mockPrisma.sensitiveField.findMany.mock.lastCall?.[0].include.endpoint.include.riskFacts.where).toEqual(active);

    await graphGet(new Request(`${url}?status=active&severity=high`, { headers }));
    expect(mockPrisma.riskFact.findMany).toHaveBeenLastCalledWith(expect.objectContaining({
      where: {
        AND: [
          {
            AND: [
              ELIGIBLE_FACT_WHERE, ACTION_QUEUE_FILTER,
              { severity: "high" },
            ],
          },
        ],
      },
    }));

    await graphGet(new Request(url, { headers }));
    expect(mockPrisma.apiEndpoint.findMany).toHaveBeenLastCalledWith(expect.objectContaining({
      include: expect.objectContaining({ riskFacts: expect.objectContaining({ where: { AND: [ELIGIBLE_FACT_WHERE] } }) }),
    }));
  });

  it("uses the configured base path for browser API requests", async () => {
    vi.stubEnv("NEXT_PUBLIC_OCULA_BASE_PATH", "/ocula");
    const fetch = vi.fn(async () => Response.json({ rules: [] }));
    vi.stubGlobal("fetch", fetch);

    await expect(apiFetch("/api/v1/rules?limit=10")).resolves.toEqual({ rules: [] });
    expect(fetch).toHaveBeenCalledWith("/ocula/api/v1/rules?limit=10", expect.anything());
  });

  it("sets and clears the session cookie under the configured base path", async () => {
    vi.stubEnv("NEXT_PUBLIC_OCULA_BASE_PATH", "/ocula");
    vi.stubEnv("OCULA_COOKIE_SECURE", "true");
    const login = await verifiedLogin("https://console.example.test/ocula/api/v1/auth/login");
    const logout = await logoutPost(new Request("https://console.example.test/ocula/api/v1/auth/logout", {
      method: "POST",
    }));

    expect(login.headers.get("set-cookie")).toMatch(/\bPath=\/ocula;/);
    expect(logout.headers.get("set-cookie")).toMatch(/\bPath=\/ocula;/);
    expect(logout.headers.get("set-cookie")).toContain("Max-Age=0");
  });

  it("publishes existing package and installer URLs without a Windows build", async () => {
    vi.spyOn(windowsPackage, "readWindowsPackage").mockResolvedValueOnce(null);
    vi.stubEnv("NEXT_PUBLIC_OCULA_BASE_PATH", "/ocula");
    const login = await verifiedLogin("https://console.example.test/ocula/api/v1/auth/login");
    const cookie = login.headers.get("set-cookie")!.split(";")[0];
    const response = await agentPackagesGet(new Request("https://console.example.test/ocula/api/v1/agents/packages", {
      headers: { cookie },
    }));
    expect(response.status).toBe(200);
    const packages = await response.json();
    expect(packages.installScriptPath).toBe("/ocula/api/v1/agents/install.sh");
    expect(packages.packages.map((pkg: { downloadPath: string }) => pkg.downloadPath)).toEqual([
      "/ocula/api/v1/agents/download/linux/amd64",
      "/ocula/api/v1/agents/download/linux/arm64",
      "/ocula/api/v1/agents/download/darwin/arm64",
      "/ocula/api/v1/agents/download/darwin/amd64",
    ]);
  });

  it("infers the HTTPS origin and configured path in the installer", async () => {
    vi.stubEnv("NEXT_PUBLIC_OCULA_BASE_PATH", "/ocula");
    const res = await installScriptGet(new Request("http://localhost:3200/ocula/api/v1/agents/install.sh?token=ocula_agt_fixture", {
      headers: { "x-forwarded-proto": "https", "x-forwarded-host": "console.example.test" },
    }));

    expect(res.status).toBe(200);
    expect(await res.text()).toContain("https://console.example.test/ocula/api/v1/agents/download/");
  });

  it("allows unauthenticated access to /api/v1/health", async () => {
    const res = await healthGet();
    expect(res.status).toBe(200);
    await expect(res.json()).resolves.toEqual({
      ok: true,
      service: "ocula-web",
    });
  });

  it("rejects unauthenticated requests to admin endpoints with 401", async () => {
    const base = "http://localhost:3000";
    const responses = await Promise.all([
      overviewGet(new Request(`${base}/api/v1/overview`)),
      graphGet(new Request(`${base}/api/v1/graph`)),
      assetsGet(new Request(`${base}/api/v1/assets`)),
      factsGet(new Request(`${base}/api/v1/facts`)),
      agentsGet(new Request(`${base}/api/v1/agents`)),
      rulesGet(new Request(`${base}/api/v1/rules`)),
      whitelistsGet(new Request(`${base}/api/v1/whitelists`)),
      ingestHarPost(
        new Request(`${base}/api/v1/ingest/har`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ har: { log: { entries: [] } } }),
        })
      ),
    ]);

    for (const res of responses) {
      expect(res.status).toBe(401);
    }
  });

  it("rejects unauthenticated or revoked agent requests with 401", async () => {
    const base = "http://localhost:3000";
    const batchNoAuth = await ingestBatchPost(
      new Request(`${base}/api/v1/ingest/batch`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ events: [] }),
      })
    );
    expect(batchNoAuth.status).toBe(401);

    const hbNoAuth = await heartbeatPost(
      new Request(`${base}/api/v1/agents/heartbeat`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ version: "0.1.0" }),
      })
    );
    expect(hbNoAuth.status).toBe(401);

    // Revoked agent token must also be rejected
    const revoked = generateAgentToken();
    mockPrisma.agentNode.findUnique.mockResolvedValue({
      id: "agt_revoked",
      name: "revoked-agent",
      tokenHash: revoked.tokenHash,
      tokenPrefix: revoked.tokenPrefix,
      status: "revoked",
    });

    const batchRevoked = await ingestBatchPost(
      new Request(`${base}/api/v1/ingest/batch`, {
        method: "POST",
        headers: {
          authorization: `Bearer ${revoked.token}`,
          "content-type": "application/json",
        },
        body: JSON.stringify({ events: [] }),
      })
    );
    expect(batchRevoked.status).toBe(401);
  });

  it("logs in admin, sets HttpOnly signed cookie, verifies /auth/me, and clears on logout", async () => {
    const creds = getAdminCredentials();

    // Bad password -> 401
    const url = "http://localhost:3000/api/v1/auth/login";
    const badRes = await verifiedLogin(url, { username: creds.username, password: "wrong-password" });
    expect(badRes.status).toBe(401);

    // Valid login -> 200 + Set-Cookie + AuditLog
    const okRes = await verifiedLogin(url, creds);
    expect(okRes.status).toBe(200);
    await expect(okRes.json()).resolves.toEqual({
      ok: true,
      username: creds.username,
    });
    expect(mockPrisma.auditLog.create).toHaveBeenCalledTimes(1);

    const setCookie = okRes.headers.get("set-cookie") ?? "";
    expect(setCookie).toContain(`${SESSION_COOKIE_NAME}=`);
    expect(setCookie.toLowerCase()).toContain("httponly");
    expect(setCookie.toLowerCase()).toContain("samesite=lax");
    expect(setCookie.toLowerCase()).toContain("path=/");

    const cookiePair = setCookie.split(";")[0];

    // /auth/me with signed cookie -> authenticated
    const meOk = await meGet(
      new Request("http://localhost:3000/api/v1/auth/me", {
        headers: { cookie: cookiePair },
      })
    );
    expect(meOk.status).toBe(200);
    await expect(meOk.json()).resolves.toEqual({
      authenticated: true,
      username: creds.username,
    });

    // /auth/me without cookie -> unauthenticated
    const meAnon = await meGet(new Request("http://localhost:3000/api/v1/auth/me"));
    await expect(meAnon.json()).resolves.toEqual({
      authenticated: false,
      username: null,
    });

    // /auth/logout clears cookie
    const logoutRes = await logoutPost(
      new Request("http://localhost:3000/api/v1/auth/logout", { method: "POST" })
    );
    expect(logoutRes.status).toBe(200);
    expect(logoutRes.headers.get("set-cookie") ?? "").toContain("Max-Age=0");
  });

  it("decompresses gzip payload on /api/v1/ingest/batch, validates schema, and calls ingestEvents", async () => {
    const active = generateAgentToken();
    mockPrisma.agentNode.findUnique.mockResolvedValue({
      id: "agt_active_1",
      name: "edge-proxy-1",
      tokenHash: active.tokenHash,
      tokenPrefix: active.tokenPrefix,
      status: "active",
      mode: "proxy",
    });
    mockPrisma.agentNode.update.mockResolvedValue({ id: "agt_active_1" });
    mockIngestEvents.mockResolvedValue({
      processedEvents: 1,
      assetsUpserted: 1,
      endpointsUpserted: 1,
      sensitiveFieldsUpserted: 1,
      factsTriggered: 1,
      factsCreated: 1,
      factsReopened: 0,
      evidencesCreated: 1,
      edgesUpserted: 4,
      skippedByWhitelist: 0,
    });

    const payload = {
      agentVersion: "0.1.0",
      mode: "proxy",
      events: [
        {
          occurredAt: "2026-12-06T05:00:00.000Z",
          host: "api.example.com",
          method: "GET",
          rawPath: "/api/users/10042",
          normalizedPath: "/api/users/{id}",
          statusCode: 200,
          authType: "none",
          sourceIp: "10.0.0.5",
          actorHash: "actor_abc",
          responseBytes: 512,
          findings: [
            {
              direction: "response_body",
              jsonPath: "$.data.phone",
              dataType: "cn_phone",
              level: "L3",
              matchedCount: 1,
              maskedSample: "138****8000",
            },
          ],
          maskedRequest: {
            queryKeys: [],
            headerKeys: ["host"],
            maskedQuery: "",
            contentType: "application/json",
          },
          maskedResponseSnippet: '{"phone":"138****8000"}',
          requestKeys: [],
          responseKeys: ["data.phone"],
        },
      ],
    };

    const gzBody = gzipSync(Buffer.from(JSON.stringify(payload), "utf8"));
    const res = await ingestBatchPost(
      new Request("http://localhost:3000/api/v1/ingest/batch", {
        method: "POST",
        headers: {
          authorization: `Bearer ${active.token}`,
          "content-type": "application/json",
          "content-encoding": "gzip",
        },
        body: new Uint8Array(gzBody),
      })
    );

    expect(res.status).toBe(200);
    const json = await res.json();
    expect(json.ok).toBe(true);
    expect(json.accepted).toBe(1);
    expect(json.summary.processedEvents).toBe(1);
    expect(mockIngestEvents).toHaveBeenCalledTimes(1);
    expect(mockIngestEvents).toHaveBeenCalledWith(
      expect.arrayContaining([
        expect.objectContaining({
          host: "api.example.com",
          normalizedPath: "/api/users/{id}",
        }),
      ]),
      { agentId: "agt_active_1" }
    );
    expect(mockPrisma.agentNode.update).toHaveBeenCalledTimes(1);

    // Invalid gzip data -> 400
    const badGzipRes = await ingestBatchPost(
      new Request("http://localhost:3000/api/v1/ingest/batch", {
        method: "POST",
        headers: {
          authorization: `Bearer ${active.token}`,
          "content-type": "application/json",
          "content-encoding": "gzip",
        },
        body: new Uint8Array(Buffer.from("not-valid-gzip")),
      })
    );
    expect(badGzipRes.status).toBe(400);
  });

  it("accepts ephemeralRaw in unified network batches while rejecting it in access-log batches", async () => {
    const active = generateAgentToken();
    mockPrisma.agentNode.findUnique.mockResolvedValue({
      id: "agt_unified_1",
      name: "unified-node-1",
      tokenHash: active.tokenHash,
      tokenPrefix: active.tokenPrefix,
      status: "active",
      mode: "unified",
      collectionPolicy: { host: true, network: true, logs: true, discovery: true },
      logCollection: [{ path: "/var/log/nginx/access.log", host: "api.example.com" }],
      samplePackets: false,
      statsJson: null,
    });
    mockPrisma.agentNode.update.mockResolvedValue({ id: "agt_unified_1" });
    mockIngestEvents.mockResolvedValue({
      processedEvents: 1,
      assetsUpserted: 1,
      endpointsUpserted: 1,
      sensitiveFieldsUpserted: 1,
      factsTriggered: 1,
      factsCreated: 1,
      factsReopened: 0,
      evidencesCreated: 1,
      edgesUpserted: 4,
      skippedByWhitelist: 0,
    });

    const rawEvent = {
      occurredAt: "2026-12-21T12:00:00.000Z",
      host: "api.example.com",
      method: "POST",
      rawPath: "/api/login",
      normalizedPath: "/api/login",
      statusCode: 200,
      authType: "none",
      sourceIp: "10.0.0.5",
      actorHash: "actor_unified",
      responseBytes: 64,
      findings: [
        {
          direction: "request_body",
          jsonPath: "$.password",
          dataType: "password",
          level: "L4",
          matchedCount: 1,
          maskedSample: "[REDACTED_PASSWORD]",
        },
      ],
      maskedRequest: {
        queryKeys: [],
        headerKeys: ["host", "content-type"],
        maskedQuery: "",
        contentType: "application/json",
      },
      maskedResponseSnippet: '{"ok":true}',
      requestKeys: ["$.password"],
      responseKeys: ["$.ok"],
      ephemeralRaw: {
        requestLine: "POST /api/login HTTP/1.1",
        requestHeaders: { Host: "api.example.com", Authorization: "Basic dXNlcjpwYXNz" },
        requestBody: '{"password":"PlainUnifiedPass!1"}',
        responseStatus: 200,
        responseBody: '{"ok":true}',
      },
    };

    const netRes = await ingestBatchPost(
      new Request("http://localhost:3000/api/v1/ingest/batch", {
        method: "POST",
        headers: {
          authorization: `Bearer ${active.token}`,
          "content-type": "application/json",
        },
        body: JSON.stringify({ agentVersion: "0.5.9", mode: "unified", events: [rawEvent] }),
      })
    );
    expect(netRes.status).toBe(200);
    expect(mockIngestEvents).toHaveBeenCalledTimes(1);
    expect(mockIngestEvents.mock.calls[0][0][0].ephemeralRaw).toEqual(rawEvent.ephemeralRaw);

    const logRes = await ingestBatchPost(
      new Request("http://localhost:3000/api/v1/ingest/batch", {
        method: "POST",
        headers: {
          authorization: `Bearer ${active.token}`,
          "content-type": "application/json",
        },
        body: JSON.stringify({
          agentVersion: "0.5.9",
          mode: "unified",
          logBatch: { streamId: "a".repeat(32), sequence: 1 },
          events: [rawEvent],
        }),
      })
    );
    expect(logRes.status).toBe(400);
  });
});
