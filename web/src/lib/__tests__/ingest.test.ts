import { beforeEach, describe, expect, it } from "vitest";
import type { PrismaClient } from "@prisma/client";
import type { IngestEvent } from "../protocol";
import {
  SlidingWindowStore,
  computePriorityScore,
  ingestEvents,
} from "../ingest";

// Lightweight in-memory Prisma mock (no external PostgreSQL needed for fast offline unit tests)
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
    graphEdges: [],
    whitelists: [],
  };

  const mock = {
    asset: {
      findUnique: async ({ where }: { where: { host?: string; id?: string } }) =>
        store.assets.find(
          (a) => (where.host ? a.host === where.host : a.id === where.id)
        ) ?? null,
      create: async ({ data }: { data: Record<string, unknown> }) => {
        const rec = {
          id: nextId("asset"),
          serviceName: null,
          owner: null,
          tags: [],
          inventoryExcluded: false,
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
          const { assetId, method, normalizedPath, observedPort } = where.assetId_method_normalizedPath_observedPort;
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
        const rec = {
          id: nextId("fact"),
          assignee: null,
          resolutionNote: null,
          excludedAt: null,
          excludedReason: null,
          supersededByFactId: null,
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
      findMany: async ({
        where,
      }: {
        where: { factId: string };
      }) => {
        return store.factEvidences
          .filter((e) => e.factId === where.factId)
          .sort(
            (a, b) =>
              (b.occurredAt as Date).getTime() - (a.occurredAt as Date).getTime()
          );
      },
      deleteMany: async ({
        where,
      }: {
        where: { id: { in: string[] } };
      }) => {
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
  };

  return { db: mock as unknown as PrismaClient, store };
}

function makeEvent(overrides: Partial<IngestEvent> = {}): IngestEvent {
  return {
    occurredAt: "2026-12-06T10:00:00.000Z",
    host: "api.demo.local",
    method: "GET",
    rawPath: "/api/v1/users/1001",
    normalizedPath: "/api/v1/users/{id}",
    statusCode: 200,
    authType: "bearer",
    sourceIp: "10.10.0.15",
    actorHash: "act_abcdef1234567890",
    responseBytes: 512,
    idTokenSample: "id_aaa111",
    findings: [],
    securitySignals: [],
    maskedRequest: {
      queryKeys: [],
      headerKeys: ["authorization"],
      maskedQuery: "",
      contentType: "application/json",
    },
    maskedResponseSnippet: '{"ok":true}',
    requestKeys: ["$.filter"],
    responseKeys: ["$.data.id"],
    ...overrides,
  };
}

describe("ingest.ts", () => {
  let db: PrismaClient;
  let store: MockStore;
  let windowStore: SlidingWindowStore;

  it("records a password on a verified plaintext packet hop with sanitized transport evidence", async () => {
    const login = makeEvent({
      host: "tbtparent.me", method: "POST", rawPath: "/surveys/api/auth/login",
      normalizedPath: "/surveys/api/auth/login", authType: "cookie",
      plaintextHttp: { scope: "loopback", destinationPort: 3218 },
      findings: [{ direction: "request_body", jsonPath: "$.password", dataType: "password", level: "L4", matchedCount: 1, maskedSample: "[REDACTED_PASSWORD]" }],
      maskedRequest: {
        queryKeys: [], headerKeys: ["content-type", "cookie"], maskedQuery: "", contentType: "application/json",
        bodyPreview: { kind: "json", shape: '{"password":"fixture-value"}' },
      },
    });
    await ingestEvents([login], { db, windowStore });
    await ingestEvents([{ ...login, plaintextHttp: undefined }], { db, windowStore, sniffTraffic: true });
    await ingestEvents([{ ...login, findings: [{ ...login.findings[0], direction: "response_body" }] }], { db, windowStore, sniffTraffic: true });
    await ingestEvents([{ ...login, findings: [{ ...login.findings[0], jsonPath: "$.password_policy" }] }], { db, windowStore, sniffTraffic: true });
    const rule = store.riskRules.find((item) => item.code === "CLEARTEXT_PASSWORD_TRANSPORT");
    expect(store.riskFacts.some((fact) => fact.ruleId === rule?.id)).toBe(false);

    const businessRequests: {index: number; id: string}[] = [];
    await ingestEvents([{...login, hasBusiness: true}], {
      db, windowStore, sniffTraffic: true, unifiedSource: "network", businessRequests,
    });
    const fact = store.riskFacts.find((item) => item.ruleId === rule?.id);
    expect(fact).toMatchObject({ status: "open", occurrenceCount: 1 });
    expect(businessRequests).toEqual([{index: 0, id: expect.any(String)}]);
    expect(store.factEvidences.find((item) => item.factId === fact?.id)).toMatchObject({
      id: businessRequests[0].id,
      matchedDataTypes: ["password"], matchedPaths: ["$.password"],
      maskedRequestJson: {
        businessPendingUntil: expect.any(Number),
        plaintextHttp: { scope: "loopback", destinationPort: 3218 },
        bodyPreview: { kind: "json", shape: '{"password":"[已遮蔽]"}' },
      },
    });
  });

  beforeEach(() => {
    const created = createMockDb();
    db = created.db;
    store = created.store;
    windowStore = new SlidingWindowStore();
  });

  const phones = {
    direction: "response_body", jsonPath: "$.data.items[*].phone_number", dataType: "cn_phone",
    level: "L3", matchedCount: 3, maskedSample: "138****5678",
  } as const;

  it("preserves the response phone count independently of the capped digest set",async()=>{
    const event=makeEvent({findings:[{...phones,matchedCount:288}],responseDistinctPhoneCount:269,
      responseValuesIncomplete:true,responseValueHashes:Array.from({length:256},(_,i)=>i.toString(16).padStart(32,"0"))});
    await ingestEvents([event],{db,windowStore});
    expect(store.factEvidences).toContainEqual(expect.objectContaining({
      maskedRequestJson:expect.objectContaining({phoneStats:{hits:288,distinct:269,paths:[phones.jsonPath]}}),
    }));
  });

  it("keeps signed resources in inventory and evaluates link and secret risks independently",async()=>{
    const link={...phones,level:"L2",dataType:"signed_resource",jsonPath:"$.data[*].sitePhoto",matchedCount:1,maskedSample:"[SIGNED_URL]"} as const;
    await ingestEvents([makeEvent({authType:"none",findings:[link],maskedResponseSnippet:'{"data":['})],{db,windowStore});
    expect(store.riskFacts).toHaveLength(0);
    expect(store.sensitiveFields[0]).toMatchObject({dataType:"signed_resource",maxBatchCount:1});
    await ingestEvents([makeEvent({findings:[link,{...link,dataType:"signed_resource_long"},
      {...link,dataType:"signed_resource_scope"},{...link,dataType:"secret_key",level:"L4",
      keyEvidence:"secret_complex",jsonPath:"$.accessKeySecret"},phones]})],{db,windowStore});
    const codes=store.riskFacts.filter(f=>f.status==="open").map(f=>store.riskRules.find(r=>r.id===f.ruleId)?.code);
    expect(codes).toEqual(expect.arrayContaining(["SIGNED_URL_LIFETIME","SIGNED_URL_SCOPE","CLOUD_ACCESS_SECRET"]));
    expect(store.sensitiveFields.some(f=>f.dataType==="cn_phone")).toBe(true);
  });

  it("keeps OSS form IDs out of the queue without suppressing subsequent secrets on the same route", async () => {
    const path = "/library/uploads/init";
    const signed = {direction:"response_body", level:"L2", dataType:"signed_resource",
      jsonPath:"$.contentUpload.fields.x-oss-credential", matchedCount:1, maskedSample:"[SIGNED_POST]"} as const;
    const send = (findings: IngestEvent["findings"]) => ingestEvents([makeEvent({
      method:"POST", rawPath:path, normalizedPath:path, statusCode:201, findings,
    })], {db,windowStore});
    await send([signed]);
    expect(store.riskFacts).toHaveLength(0);
    expect(store.sensitiveFields[0]).toMatchObject({dataType:"signed_resource",level:"L2"});
    await send([{...signed,dataType:"signed_resource_long"}]);
    await send([signed,{...signed,level:"L4",dataType:"secret_key",keyEvidence:"secret_complex",
      jsonPath:"$.contentUpload.fields.accessKeySecret",maskedSample:"[REDACTED_SECRET]"}]);
    const open = store.riskFacts.filter(f=>f.status==="open").map(f=>store.riskRules.find(r=>r.id===f.ruleId)?.code);
    expect(open).toEqual(expect.arrayContaining(["SIGNED_URL_LIFETIME","CLOUD_ACCESS_SECRET"]));
    expect(open).not.toContain("SECRET_KEY_RESPONSE_LEAK");
  });

  it("keeps legacy IDs for review without raising a critical secret leak on a clipped photo list",async()=>{
    await ingestEvents([makeEvent({findings:[{...phones,level:"L4",dataType:"aliyun_ak",jsonPath:"$.data[*].sitePhoto",matchedCount:231}],
      maskedResponseSnippet:'{"data":['})],{db,windowStore});
    const rule=store.riskRules.find(r=>r.code==="SECRET_KEY_RESPONSE_LEAK");
    expect(store.riskFacts.find(f=>f.ruleId===rule?.id)).toMatchObject({status:"observing",severity:"low"});
    expect(store.riskFacts.some(f=>f.status==="open")).toBe(false);
  });

  it("observes only static fragments and retains stronger structural evidence on the same endpoint", async () => {
    const path="/assets/main.js";
    const field={...phones,matchedCount:1,jsonPath:"$raw",dataType:"private_key",level:"L4",artifactSha256:"a".repeat(64)} as const;
    const send=(keyEvidence:"pem_fragment"|"pem_parsed")=>ingestEvents([makeEvent({
      rawPath:path,normalizedPath:path,authType:"none",findings:[{...field,keyEvidence}],
    })],{db,windowStore});
    const fact=()=>store.riskFacts.find(f=>f.ruleId===store.riskRules.find(r=>r.code==="SECRET_KEY_RESPONSE_LEAK")?.id);
    await send("pem_fragment");
    expect(fact()).toMatchObject({status:"observing",severity:"low"});
    expect(store.riskFacts.some(f=>f.status==="open")).toBe(false);
    await send("pem_parsed");
    expect(fact()).toMatchObject({status:"open",severity:"critical"});
    expect(store.factEvidences.some(e=>JSON.stringify(e.maskedRequestJson).includes("pem_parsed"))).toBe(true);
    expect(store.factEvidences.some(e=>JSON.stringify(e.maskedRequestJson).includes(field.artifactSha256))).toBe(true);
    await send("pem_fragment");
    expect(fact()).toMatchObject({status:"open",severity:"critical"});
  });

  it("observes only weak secrets and escalates a separate credential in the same response",async()=>{
    const weak={...phones,matchedCount:1,jsonPath:"$.secret",dataType:"secret_key",keyEvidence:"secret_weak",level:"L4"} as const;
    await ingestEvents([makeEvent({findings:[weak]})],{db,windowStore});
    expect(store.riskFacts.every(f=>f.status==="observing")).toBe(true);
    await ingestEvents([makeEvent({findings:[weak,{...weak,keyEvidence:"secret_complex",jsonPath:"$.clientSecret"}]})],{db,windowStore});
    expect(store.riskFacts.some(f=>f.status==="open" && f.severity==="high")).toBe(true);
  });

  it("keeps exported tokens actionable even on an auth path",async()=>{
    const jwt={...phones,matchedCount:1,jsonPath:"$.data.token",dataType:"jwt",level:"L4"} as const;
    await ingestEvents([makeEvent({rawPath:"/auth/export",normalizedPath:"/auth/export",findings:[jwt]})],{db,windowStore});
    expect(store.riskFacts.some(f=>f.status==="open")).toBe(true);
  });

  it("observes URL phones, grades mixed PII and JWT low, retains stronger password evidence",async()=>{
    const mobile={...phones,matchedCount:1,direction:"query",jsonPath:"$.query.mobile"} as const;
    const jwt={...mobile,dataType:"jwt",level:"L4",jsonPath:"$.query.token"} as const;
    const send=(findings:IngestEvent["findings"])=>ingestEvents([makeEvent({findings})],{db,windowStore});
    await send([mobile]);
    expect(store.riskFacts).toMatchObject([{severity:"low",status:"observing"}]);
    await send([mobile,jwt]);
    expect(store.riskFacts[0]).toMatchObject({severity:"low",status:"open"});
    await send([{...mobile,dataType:"china_id_card",jsonPath:"$.query.idcard",level:"L4"},mobile]);
    expect(store.riskFacts[0].severity).toBe("low");
    await send([{...jwt,dataType:"password",jsonPath:"$.query.password"},jwt]);
    expect(store.riskFacts[0].severity).toBe("medium");
    await send([mobile]);
    expect(store.riskFacts[0]).toMatchObject({severity:"medium",status:"open"});
  });

  it("keeps form credentials and rejected input in inventory without creating a leak", async () => {
    const form = { ...phones, direction:"request_body", jsonPath:"$raw", dataType:"jwt", level:"L4" } as const;
    await ingestEvents([makeEvent({findings:[form]}),makeEvent({statusCode:400, authType:"none",
      findings:[{...form,dataType:"password",jsonPath:"$.password"},{...form,dataType:"cn_phone",jsonPath:"$.account"}]})], {db,windowStore});
    expect(store.sensitiveFields).toHaveLength(3);
    expect(store.riskFacts).toHaveLength(0);
  });

  it("filters menu metadata before scoring while preserving a real secret and URL credential", async () => {
    const flag = {...phones,dataType:"password",level:"L4",jsonPath:"$.data.menuList[*].isPassword",matchedCount:55} as const;
    const href = {...phones,jsonPath:"$.data.menuList[*].menuHref"};
    await ingestEvents([makeEvent({findings:[flag,href], responseDistinctPhoneCount:1})],{db,windowStore});
    expect(store.sensitiveFields.map(f=>f.jsonPath)).toEqual([href.jsonPath]);
    expect(store.riskFacts).toMatchObject([{status:"observing", severity:"low"}]);
    await ingestEvents([makeEvent({statusCode:400,authType:"none",findings:[flag,
      {...flag,jsonPath:"$.password",matchedCount:1},{...flag,direction:"query",dataType:"jwt",jsonPath:"$.query.openid",matchedCount:1}]})],{db,windowStore});
    const active = store.riskFacts.filter(f=>f.status==="open");
    expect(active.map(f=>store.riskRules.find(r=>r.id===f.ruleId)?.code).sort()).toEqual(["QUERY_SENSITIVE_LEAK","SECRET_KEY_RESPONSE_LEAK"]);
    expect(store.factEvidences.some(e=>JSON.stringify(e.maskedRequestJson).includes("UNAUTH_SENSITIVE_PLAINTEXT"))).toBe(true);
  });

  it("rechecks legacy station latitude hits against complete responses before scoring", async () => {
    const path = "/third-server/busInfo/getStationList.do";
    const card = "4532015112830366";
    const lat = { ...phones, level: "L4", dataType: "bank_card", matchedCount: 1, jsonPath: "$.data[*].staLat" } as const;
    const body = (values: string[]) => JSON.stringify({ data: values.map(staLat => ({ staLat })) });
    const responseBody = body(["32." + card, "32.123456789123456"]);
    const event = makeEvent({ rawPath: path, normalizedPath: path, authType: "none", findings: [lat],
      responseBytes: responseBody.length, ephemeralRaw: { responseBody } });
    await ingestEvents([event], { db, windowStore });
    expect(store.sensitiveFields).toHaveLength(0);
    expect(store.riskFacts).toHaveLength(0);
    const mixed = body(["32." + card, card]);
    await ingestEvents([
      { ...event, responseBytes: mixed.length, ephemeralRaw: { responseBody: mixed } },
      { ...event, ephemeralRaw: undefined },
      { ...event, ephemeralRaw: { responseBody, truncated: true } },
      { ...event, ephemeralRaw: { responseBody: "{" } },
      { ...event, findings: [{ ...lat, matchedCount: 2 }] },
    ], { db, windowStore });
    expect(store.sensitiveFields).toMatchObject([{ jsonPath: lat.jsonPath, hitCount: 5 }]);
  });

  it("treats passive PII as a review, excludes department numbers and preserves real payment data",async()=>{
    const card={...phones,level:"L4",dataType:"bank_card",matchedCount:1,jsonPath:"$.data.activeDeptIds"} as const;
    await ingestEvents([makeEvent({authType:"none",findings:[phones,card,{...card,jsonPath:"$.paymentCard"}]})],{db,windowStore});
    expect(store.sensitiveFields.map(f=>f.jsonPath).sort()).toEqual([phones.jsonPath,"$.paymentCard"]);
    expect(store.riskFacts.every(f=>f.status==="observing" && f.severity!=="critical")).toBe(true);
    expect(store.riskFacts.some(f=>String(f.title).includes("鉴权待核实"))).toBe(true);
  });

  it("keeps real bulk and secret hits actionable alongside untrusted gateway hints",async()=>{
    const event=makeEvent({authType:"none",requestKeys:["$.token"],responseDistinctPhoneCount:23,
      findings:[{...phones,matchedCount:23}]});
    await ingestEvents([event],{db,windowStore});
    const active=()=>store.riskFacts.filter(f=>f.status==="open").map(f=>store.riskRules.find(r=>r.id===f.ruleId)?.code);
    expect(active()).toEqual(["BULK_SENSITIVE_EXPORT"]);
    await ingestEvents([{...event,findings:[{...phones,dataType:"private_key",level:"L4",jsonPath:"$.privateKey"}]}],{db,windowStore});
    expect(active()).toContain("SECRET_KEY_RESPONSE_LEAK");
  });

  const access={...phones,level:"L4",dataType:"jwt",jsonPath:"$.data.accessToken",matchedCount:1} as const;
  const bindPath="/wx/api/v1/binding/verify-and-bind";
  const boundToken={...access,jsonPath:"$.data.token"};
  const binding=makeEvent({method:"POST",authType:"none",normalizedPath:bindPath,rawPath:bindPath,
    requestKeys:["$.phone","$.code","$.wxLoginCode"],responseKeys:["$.data.token","$.data.user.id"],findings:[boundToken]});
  it.each([
    [bindPath,binding.requestKeys],["/api/binding/confirm",["$.mobile","$.smsCode"]],
    ["/api/wechat/bindPhone",["$.wxLoginCode","$.phoneCode"]],
  ] as const)("keeps one verified binding session in inventory on %s",async(path,keys)=>{
    await ingestEvents([{...binding,rawPath:path,normalizedPath:path,requestKeys:[...keys]}],{db,windowStore});
    expect(store.riskFacts).toHaveLength(0);
    expect(store.sensitiveFields).toContainEqual(expect.objectContaining({jsonPath:boundToken.jsonPath,dataType:"jwt"}));
  });
  it("reviews personal data separately from binding tokens, then escalates new secrets",async()=>{
    await ingestEvents([{...binding,findings:[boundToken,{...phones,matchedCount:1},
      {...access,jsonPath:"$.data.user.identity",dataType:"china_id_card"}]}],{db,windowStore});
    expect(store.factEvidences.length).toBeGreaterThan(0);
    for(const e of store.factEvidences){
      expect(e.matchedDataTypes).toEqual(expect.arrayContaining(["cn_phone","china_id_card"]));
      expect(e.matchedDataTypes).not.toContain("jwt");
    }
    await ingestEvents([{...binding,findings:[boundToken,{...access,jsonPath:"$.key",dataType:"private_key"}]}],{db,windowStore});
    const rule=store.riskRules.find(r=>r.code==="SECRET_KEY_RESPONSE_LEAK");
    expect(store.riskFacts.find(f=>f.ruleId===rule?.id)).toMatchObject({status:"open",severity:"critical"});
  });
  it.each([
    {requestKeys:["$.phone","$.code"]},{requestKeys:["$.wxLoginCode"]},{requestKeys:["$.phone","$.wxLoginCode"]},
    {method:"GET"},{statusCode:403},{responseValuesIncomplete:true},{rawPath:"/other"},
    {normalizedPath:"/api/orders",rawPath:"/api/orders"},{normalizedPath:"/binding/unbind",rawPath:"/binding/unbind"},
    {responseKeys:["$.data.token"]},{responseKeys:[...binding.responseKeys,"$.data.users[*].id"]},
    {responseKeys:[...binding.responseKeys,"$.other.token"]},{responseKeys:[...binding.responseKeys,"$.data.password"]},
    {findings:[{...boundToken,matchedCount:2}]},{findings:[boundToken,{...boundToken,jsonPath:"$.other.token"}]},
    {findings:[boundToken,{...access,jsonPath:"$.password",dataType:"password"}]},
  ])("retains binding warnings when the exchange is ambiguous %#",async overrides=>{
    await ingestEvents([{...binding,...overrides}],{db,windowStore});
    const rule=store.riskRules.find(r=>r.code==="SECRET_KEY_RESPONSE_LEAK");
    expect(store.riskFacts.find(f=>f.ruleId===rule?.id)).toMatchObject({status:"open"});
  });
  const demoPath="/api/auth/demo-token";
  it.each([
    {route:"query-user",request:["$.phoneCode","$.wxLoginCode"],tokens:["$.data.session.accessToken","$.data.session.refreshToken"],
      keys:["$.data.session.expiresIn","$.data.session.user.id"]},
    {route:"verify-password-and-bind",request:["$.wxLoginCode","$.account","$.password"],tokens:["$.data.token"],keys:["$.data.user.id"]},
  ])("only removes the duplicate credential hint for a complete binding exchange on $route",async ({route,request,tokens,keys})=>{
    const path="/api/binding/"+route;
    const issue=makeEvent({method:"POST",rawPath:path,normalizedPath:path,authType:"none",requestKeys:request,
      responseKeys:[...tokens,...keys],findings:[...tokens.map(jsonPath=>({...access,jsonPath})),
        ...(route==="query-user"?[]:[{...access,dataType:"password",direction:"request_body" as const,jsonPath:"$.password"}]),phones]});
    const leak=()=>store.riskFacts.find(f=>f.ruleId===store.riskRules.find(r=>r.code==="SECRET_KEY_RESPONSE_LEAK")?.id);
    await ingestEvents([issue],{db,windowStore});
    expect(leak()).toBeUndefined();
    expect(store.factEvidences.some(e=>Array.isArray(e.matchedDataTypes) && e.matchedDataTypes.includes("cn_phone"))).toBe(true);
    await ingestEvents([{...issue,requestKeys:[]}],{db,windowStore});
    expect(leak()).toBeDefined();
  });

  it("recognizes a complete session exchange outside the auth namespace, not arbitrary token responses",async()=>{
    const path="/api/session/create";
    const issue=makeEvent({method:"POST",normalizedPath:path,rawPath:path,authType:"none",requestKeys:["$.code"],
      responseKeys:[access.jsonPath,"$.data.tokenType","$.data.expiresIn"],findings:[access]});
    await ingestEvents([issue],{db,windowStore});
    expect(store.riskFacts).toHaveLength(0);
    expect(store.sensitiveFields[0].dataType).toBe("jwt");
    await ingestEvents([{...issue,findings:[access,{...access,dataType:"private_key",jsonPath:"$.privateKey"}]}],{db,windowStore});
    expect(store.riskFacts.some(f=>f.status==="open" && f.severity==="critical")).toBe(true);
  });

  it.each([{statusCode:403},{requestKeys:[]},{responseValuesIncomplete:true},
    {responseKeys:[access.jsonPath,"$.expiresIn","$.tokenType"]},{findings:[{...access,matchedCount:2}]}])(
    "retains unexpected session response %#",async overrides=>{
      const path="/api/session/create";
      await ingestEvents([makeEvent({method:"POST",normalizedPath:path,rawPath:path,requestKeys:["$.code"],
        responseKeys:[access.jsonPath,"$.data.tokenType","$.data.expiresIn"],findings:[access],...overrides})],{db,windowStore});
      expect(store.riskFacts.some(f=>f.status==="open")).toBe(true);
    });

  it("distinguishes status metadata and correlation numbers from real credentials",async()=>{
    await ingestEvents([makeEvent({findings:[
      {...access,dataType:"password",jsonPath:"$.data.passStatus"},
      {...phones,matchedCount:1,jsonPath:"$.data.correlationId"},
      {...access,dataType:"password",jsonPath:"$.data.accountPassword"},
    ]})],{db,windowStore});
    expect(store.sensitiveFields.find(f=>f.jsonPath==="$.data.correlationId")?.reviewState).toBe("pending");
    expect(store.sensitiveFields.some(f=>f.jsonPath==="$.data.passStatus")).toBe(false);
    for(const evidence of store.factEvidences)expect(evidence.matchedPaths).toEqual(["$.data.accountPassword"]);
    expect(store.riskFacts.some(f=>f.status==="open")).toBe(true);
  });

  const profileFields=[{...phones,jsonPath:"$.data.mobile",matchedCount:1},
    {...access,jsonPath:"$.data.idNumber",dataType:"china_id_card"},
    {...phones,jsonPath:"$.data.email",matchedCount:1,dataType:"email"}];
  const profile=makeEvent({normalizedPath:"/wx/api/v1/mine/info",rawPath:"/wx/api/v1/mine/info",
    requestKeys:[],actorHash:"act_"+"a".repeat(20),responseKeys:profileFields.map(f=>f.jsonPath),findings:profileFields});
  it("retains profile inventory without redundant passive facts for a single credentialed self read", async()=>{
    await ingestEvents([profile],{db,windowStore});
    expect(store.riskFacts).toHaveLength(0);
    expect(store.sensitiveFields).toHaveLength(3);
    expect(store.endpoints[0].isShadow).toBe(true);
    const shadow=store.riskRules.find(r=>r.code==="SHADOW_API_SENSITIVE_FLOW")!;
    shadow.localOverrideJson={severity:"high"};
    await ingestEvents([profile],{db,windowStore});
    expect(store.riskFacts.some(f=>f.ruleId===shadow.id && f.severity==="high")).toBe(true);
  });
  it.each([{authType:"none" as const},{statusCode:403},{actorHash:""},{responseValuesIncomplete:true},
    {maskedRequest:{...profile.maskedRequest,queryKeys:["userId"]}},{responseKeys:[...profile.responseKeys,"$.data.users[*].name"]},
    {findings:[{...profileFields[0],matchedCount:22}],responseDistinctPhoneCount:22}])(
    "keeps evidence on ambiguous or exceptional profile reads %#",async overrides=>{
      await ingestEvents([{...profile,...overrides}],{db,windowStore});
      expect(store.riskFacts.length).toBeGreaterThan(0);
      if("responseDistinctPhoneCount" in overrides || overrides.statusCode===403)
        expect(store.riskFacts.some(f=>f.status==="open")).toBe(true);
    });
  const demo=makeEvent({method:"POST",authType:"none",rawPath:demoPath,normalizedPath:demoPath,
    responseKeys:[access.jsonPath,"$.data.tokenType","$.data.expiresIn"],findings:[access]});

  const wechat=makeEvent({method:"POST",authType:"none",rawPath:"/auth/wechat",normalizedPath:"/auth/wechat",
    statusCode:201, requestKeys:["$.code"],responseKeys:["$.accessToken","$.expiresIn","$.refreshToken"],
    findings:[{...access,jsonPath:"$.accessToken"}]});

  const smsPath="/ha_smart_city/app/api/v1/auth/login/sms";
  const sms=makeEvent({...wechat,rawPath:smsPath,normalizedPath:smsPath,statusCode:200,
    requestKeys:["$.challengeId","$.code","$.deviceId","$.deviceName","$.phone"],
    responseKeys:["$.accessToken","$.expiresIn","$.refreshToken","$.user","$.user.id","$.user.level","$.user.phone"]});
  it.each([
    {path:smsPath,requestKeys:sms.requestKeys},
    {path:"/auth/login/phone",requestKeys:["$.phone","$.smsCode"]},
    {path:"/auth/login/mobile/",requestKeys:["$.mobile","$.otp"]},
    {path:"/auth/login/password",requestKeys:["$.username","$.password"]},
  ])("keeps a single segmented login session in inventory on $path",async({path,requestKeys})=>{
    await ingestEvents([{...sms,rawPath:path,normalizedPath:path,requestKeys}],{db,windowStore});
    expect(store.riskFacts).toHaveLength(0);
    expect(store.sensitiveFields).toContainEqual(expect.objectContaining({jsonPath:"$.accessToken",dataType:"jwt"}));
  });
  it("keeps unrelated PII evidence when an SMS login issues both session tokens",async()=>{
    await ingestEvents([{...sms,findings:[...sms.findings,{...access,jsonPath:"$.refreshToken"},
      {...phones,matchedCount:1,jsonPath:"$.user.phone"}]}],{db,windowStore});
    expect(store.factEvidences.length).toBeGreaterThan(0);
    for(const evidence of store.factEvidences)expect(evidence.matchedDataTypes).toEqual(["cn_phone"]);
  });
  it.each([
    {requestKeys:["$.phone","$.challengeId"]},{requestKeys:["$.code"]},
    {rawPath:"/auth/login/password",normalizedPath:"/auth/login/password"},
    {rawPath:"/bulk/login/sms",normalizedPath:"/bulk/login/sms"},
    {method:"GET" as const},{statusCode:403},{responseValuesIncomplete:true},
    {responseKeys:["$.accessToken","$.refreshToken"]},
    {responseKeys:[...sms.responseKeys,"$.users[*].accessToken"]},
    {responseKeys:[...sms.responseKeys,"$.user.privateKey"]},
    {findings:[{...sms.findings[0],matchedCount:2}]},
    {findings:[...sms.findings,{...access,jsonPath:"$.password",dataType:"password"}]},
    {findings:[...sms.findings,{...access,jsonPath:"$.privateKey",dataType:"private_key"}]},
  ])("retains unexpected segmented login responses %#",async overrides=>{
    await ingestEvents([{...sms,...overrides}],{db,windowStore});
    const rule=store.riskRules.find(r=>r.code==="SECRET_KEY_RESPONSE_LEAK");
    expect(store.riskFacts.find(f=>f.ruleId===rule?.id)).toMatchObject({status:"open"});
  });

  const silentPath="/wx/api/v1/auth/silent-login";
  const refresh={...access,jsonPath:"$.data.refreshToken"};
  const silent=makeEvent({method:"POST",authType:"none",rawPath:silentPath,normalizedPath:silentPath,
    requestKeys:["$.code"],responseKeys:[access.jsonPath,refresh.jsonPath,"$.data.expiresIn"],findings:[access,refresh]});
  it.each([[silentPath,"$.code"],["/auth/passwordless-login","$.otp"],["/wx/login","$.wxLoginCode"],
    ["/api/wechatLogin","$.js_code"],["/auth/login/silent","$.code"],["/auth/wechat","$.wxLoginCode"]])(
    "keeps a single code-login session in inventory on %s",async(path,input)=>{
      await ingestEvents([{...silent,normalizedPath:path,rawPath:path,requestKeys:[input]}],{db,windowStore});
      expect(store.riskFacts).toHaveLength(0);
      expect(store.sensitiveFields.map(f=>f.jsonPath).sort()).toEqual([access.jsonPath,refresh.jsonPath]);
    });
  it.each([
    {requestKeys:[]},{method:"GET" as const},{statusCode:403},{responseValuesIncomplete:true},
    {normalizedPath:"/orders/detail",rawPath:"/orders/detail"},
    {responseKeys:[access.jsonPath,refresh.jsonPath]},{responseKeys:[...silent.responseKeys,"$.other.token"]},
    {responseKeys:[...silent.responseKeys,"$.items[*].name"]},
    {findings:[{...access,matchedCount:2},refresh]},{findings:[access,{...refresh,jsonPath:"$.other.refreshToken"}]},
    {findings:[access,refresh,{...access,jsonPath:"$.privateKey",dataType:"private_key"}]},
    {findings:[access,refresh,{...access,jsonPath:"$.password",dataType:"password"}]},
  ])("keeps unexpected login output actionable %#",async overrides=>{
    await ingestEvents([{...silent,...overrides}],{db,windowStore});
    const rule=store.riskRules.find(r=>r.code==="SECRET_KEY_RESPONSE_LEAK");
    expect(store.riskFacts.find(f=>f.ruleId===rule?.id)).toMatchObject({status:"open"});
  });
  it("keeps unrelated personal data findings alongside a silent login",async()=>{
    await ingestEvents([{...silent,findings:[access,refresh,{...phones,matchedCount:1}]}],{db,windowStore});
    expect(store.factEvidences.length).toBeGreaterThan(0);
    for(const evidence of store.factEvidences)expect(evidence.matchedDataTypes).toEqual(["cn_phone"]);
  });

  it.each(["/auth/wechat","/task-sprite/api/auth/wechat","/api/oauth/github/callback","/oauth2/callback","/oidc/callback"])(
    "recognizes one code exchange on %s and retains API inventory",async path=>{
      await ingestEvents([{...wechat,normalizedPath:path,rawPath:path}],{db,windowStore});
      expect(store.riskFacts).toHaveLength(0);
      expect(store.sensitiveFields).toContainEqual(expect.objectContaining({jsonPath:"$.accessToken",dataType:"jwt"}));
    });

  it.each([
    {...wechat,method:"GET" as const}, {...wechat,statusCode:403}, {...wechat,requestKeys:[]},
    {...wechat,normalizedPath:"/api/orders",rawPath:"/api/orders"},
    {...wechat,findings:[{...wechat.findings[0],matchedCount:2}]},
    {...wechat,responseKeys:[...wechat.responseKeys,"$.users[*].accessToken"]},
    {...wechat,responseKeys:["$.accessToken","$.expiresIn","$.data.refreshToken"]},
    {...wechat,findings:[...wechat.findings,{...access,dataType:"private_key" as const,jsonPath:"$.key"}]},
    {...wechat,responseValuesIncomplete:true},
  ])("keeps suspicious third-party token response %# actionable",async event=>{
    await ingestEvents([event],{db,windowStore});
    const rule=store.riskRules.find(r=>r.code==="SECRET_KEY_RESPONSE_LEAK");
    expect(store.riskFacts.find(f=>f.ruleId===rule?.id)).toMatchObject({status:"open"});
  });

  it("retains unrelated PII findings during a code exchange",async()=>{
    await ingestEvents([{...wechat,findings:[...wechat.findings,phones]}],{db,windowStore});
    expect(store.factEvidences.length).toBeGreaterThan(0);
    for(const evidence of store.factEvidences)expect(evidence.matchedDataTypes).toEqual(["cn_phone"]);
  });

  it("keeps a demo session field in inventory without reporting a leak, anonymous disclosure or shadow flow",async()=>{
    await ingestEvents([demo],{db,windowStore});
    expect(store.sensitiveFields).toContainEqual(expect.objectContaining({jsonPath:access.jsonPath,dataType:"jwt"}));
    expect(store.riskFacts).toHaveLength(0);
    await ingestEvents([{...demo,findings:[access,phones]}],{db,windowStore});
    expect(store.factEvidences.length).toBeGreaterThan(0);
    for (const evidence of store.factEvidences) expect(evidence.matchedDataTypes).toEqual(["cn_phone"]);
  });

  it.each([
    {...demo,method:"GET" as const},
    {...demo,statusCode:403},
    {...demo,responseKeys:[access.jsonPath]},
    {...demo,responseKeys:[access.jsonPath,"$.tokenType","$.expiresIn"]},
    {...demo,normalizedPath:"/api/orders/demo-token",rawPath:"/api/orders/demo-token"},
    {...demo,findings:[{...access,matchedCount:2}]},
    {...demo,findings:[{...access,jsonPath:"$.data.admin.accessToken"}]},
    {...demo,findings:[access,{...access,dataType:"private_key",jsonPath:"$.data.key"}]},
    {...demo,findings:[access,{...access,dataType:"password",jsonPath:"$.data.password"}]},
  ])("keeps abnormal token response %# actionable",async event=>{
    await ingestEvents([event],{db,windowStore});
    const rule=store.riskRules.find(r=>r.code==="SECRET_KEY_RESPONSE_LEAK");
    expect(store.riskFacts.find(f=>f.ruleId===rule?.id)).toMatchObject({status:"open"});
  });

  it("retains account PII as a review during session issuance and escalates private keys",async()=>{
    const token={...phones,level:"L4",dataType:"jwt",jsonPath:"$.data.token",matchedCount:1} as const;
    const login=makeEvent({method:"POST",authType:"none",normalizedPath:"/api/verifyBinding",
      findings:[{...token,direction:"request_body",dataType:"password",jsonPath:"$.password"},token,phones]});
    await ingestEvents([login],{db,windowStore});
    const active=()=>store.riskFacts.filter(f=>f.status==="open").map(f=>store.riskRules.find(r=>r.id===f.ruleId)?.code);
    expect(active()).toEqual([]);
    const authRule=store.riskRules.find(r=>r.code==="UNAUTH_SENSITIVE_PLAINTEXT");
    expect(store.riskFacts.find(f=>f.ruleId===authRule?.id)).toMatchObject({status:"observing"});
    await ingestEvents([{...login,findings:[{...token,dataType:"private_key"}]}],{db,windowStore});
    expect(active()).toContain("SECRET_KEY_RESPONSE_LEAK");
  });

  it("checks the original trace header before discarding an older agent's phone match", async () => {
    const event = makeEvent({ authType: "none", findings: [{
      ...phones, direction: "header", jsonPath: "$.header.x-request-id", matchedCount: 1,
    }] });
    const withId = (value: string) => ({ ...event, ephemeralRaw: { requestHeaders: { "X-Request-ID": value } } });
    await ingestEvents([withId("e0c43961-cdef-41ca-b35c-a13812345678")], { db, windowStore });
    expect(store.sensitiveFields).toHaveLength(0);
    expect(store.riskFacts).toHaveLength(0);
    await ingestEvents([event, withId("13812345678")], { db, windowStore });
    expect(store.sensitiveFields).toMatchObject([{ hitCount: 2 }]);
  });

  it("skips rule storage for metadata-only batches", async () => {
    Object.assign(db, { riskRule: { findMany: () => { throw Error("unexpected rule read"); } } });
    await ingestEvents([makeEvent()], { db, windowStore, metadataOnly: true });
    expect(store.endpoints).toHaveLength(1);
    expect(store.riskRules).toHaveLength(0);
  });

  it("routes only opted-in field thresholds and respects mode, direction and disabled rules", async () => {
    const config = { direction: "response_body", dataType: "cn_phone", minCount: 5 };
    const custom = { id: "ext", code: "CUSTOM_PHONE", name: "phones", category: "field_threshold",
      enabled: true, isBuiltin: false, severity: "medium", mode: "observe", ruleConfigJson: config };
    store.riskRules.push({ ...custom, id: "higher", code: "HIGHER", ruleConfigJson: { ...config, minCount: 6 } },
      custom, { ...custom, id: "old", code: "OLD", category: "custom" },
      { ...custom, id: "off", code: "OFF", enabled: false }, { ...custom, id: "other", code: "OTHER",
        ruleConfigJson: { ...config, dataType: "email" } });
    const extra = { ...phones, jsonPath: "$.other", matchedCount: 2 };
    const run = (findings: IngestEvent["findings"]) => ingestEvents([makeEvent({findings})], { db, windowStore });
    await run([phones, { ...extra, direction: "query" }]);
    expect(store.riskFacts.filter(f => f.ruleId === "ext")).toHaveLength(0);
    await run([phones, extra]);
    expect(store.riskFacts.filter(f => ["ext", "old", "off", "other", "higher"].includes(String(f.ruleId))))
      .toMatchObject([{ ruleId: "ext", status: "observing", maxAffectedRecords: 5 }]);
    custom.mode = "enforce";
    await run([phones, extra]);
    expect(store.riskFacts.find(f => f.ruleId === "ext")).toMatchObject({status: "open", occurrenceCount: 2});
    custom.enabled = false;
    await run([phones, extra]);
    expect(store.riskFacts.find(f => f.ruleId === "ext")?.occurrenceCount).toBe(2);
  });

  it("keeps explicit image metadata denials in attack events only", async () => {
    const observations: unknown[] = [];
    Object.assign(db, { attackObservation: { upsert: async ({ create }: { create: unknown }) => observations.push(create) } });
    const signal = { signalType: "cmd_injection_or_ssrf", direction: "query", location: "$.query.url",
      sampleSnippet: "http://169.254.169.254/" } as const;
    const denied = makeEvent({ rawPath: "/_next/image", normalizedPath: "/_next/image", statusCode: 400,
      maskedResponseSnippet: '"url" parameter is not allowed', securitySignals: [signal] });
    await ingestEvents([denied], { db, windowStore });
    expect(store.riskFacts).toHaveLength(0);
    expect(observations).toMatchObject([{ outcome: "blocked", blocked: true, reason: "image_url_denied",
      ruleCode: "CMD_INJECTION_OR_SSRF", httpStatus: 400 }]);
    for (const change of [{ statusCode: 200 }, { maskedResponseSnippet: "Bad Request" },
      { normalizedPath: "/other" }, { securitySignals: [{ ...signal, sampleSnippet: "other" }] },
      { securitySignals: [signal, { ...signal, location: "$.query.other" }] }]) {
      const before = store.factEvidences.length;
      await ingestEvents([{ ...denied, ...change }], { db, windowStore });
      expect(store.factEvidences.length).toBeGreaterThan(before);
    }
    expect(observations.filter(row=>(row as {outcome:string}).outcome==="blocked")).toHaveLength(1);
    expect(observations.slice(1)).toEqual(Array.from({length:5},()=>expect.objectContaining({
      outcome:"attempt",reason:"request_signal",evidenceId:expect.any(String),
    })));
  });

  it("retains reviewed sync response phones as flows and escalates changes in context", async () => {
    const field = { ...phones, jsonPath: "$.changes[*].task.description", matchedCount: 2 };
    const sync = makeEvent({ host: "tbtparent.me", method: "POST", rawPath: "/task-sprite/sync",
      normalizedPath: "/task-sprite/sync", findings: [field] });
    await ingestEvents([sync], { db, windowStore });
    expect(store.sensitiveFields).toMatchObject([{ jsonPath: field.jsonPath, maxBatchCount: 2 }]);
    expect(store.endpoints[0].isShadow).toBe(true);
    expect(store.riskFacts).toHaveLength(0);
    for (const change of [{ authType: "none" as const }, { host: "other.example" }, { statusCode: 403 },
      { responseValuesIncomplete: true }, { findings: [{ ...field, matchedCount: 3 }] },
      { findings: [phones] }, { findings: [field, { ...field, dataType: "private_key" as const, level: "L4" as const }] }]) {
      const before = store.factEvidences.length;
      await ingestEvents([{ ...sync, ...change }], { db, windowStore });
      expect(store.factEvidences.length).toBeGreaterThan(before);
    }
  });

  it("keeps reviewed routes in inventory while retaining independent exposure rules", async () => {
    const admin = makeEvent({ host: "www.counttech.cloud", rawPath: "/api/admins", normalizedPath: "/api/admins", findings: [phones] });
    const project = makeEvent({ host: "tbtparent.me", rawPath: "/projects/42", normalizedPath: "/projects/{id}" });
    await ingestEvents([admin, project], { db, windowStore });
    expect(store.endpoints.map(ep => ep.isShadow)).toEqual([false, false]);
    expect(store.riskFacts).toHaveLength(0);
    expect(store.sensitiveFields).toMatchObject([{ dataType: "cn_phone", maxBatchCount: 3 }]);
    await ingestEvents([{ ...admin, authType: "none" }, { ...admin, findings: [{ ...phones, matchedCount: 20 }], responseDistinctPhoneCount: 20 }], { db, windowStore });
    expect(store.riskFacts.map(f => store.riskRules.find(r => r.id === f.ruleId)?.code))
      .toEqual(["UNAUTH_SENSITIVE_PLAINTEXT", "BULK_SENSITIVE_EXPORT"]);
    store.assets[0].status = "registered";
    await ingestEvents([{ ...admin, rawPath: "/api/new", normalizedPath: "/api/new" },
      { ...admin, host: "www.counttech.cloud:6002" }, { ...project, method: "POST" }], { db, windowStore });
    expect(store.endpoints.slice(2).map(ep => ep.isShadow)).toEqual([true, true, true]);
  });

  it("keeps authenticated phone reads in inventory review regardless of the raw hit count", async () => {
    const event = makeEvent({ findings: [phones] });
    await ingestEvents([event], { db, windowStore });
    expect(store.riskFacts).toMatchObject([{ severity: "low", status:"observing", maxAffectedRecords: 3 }]);
    await ingestEvents([{ ...event, findings: [{ ...phones, matchedCount: 5 }] }, event], { db, windowStore });
    expect(store.riskFacts).toMatchObject([{ severity: "low", status:"observing", maxAffectedRecords: 5 }]);
  });

  it("honors a locally enforced high shadow severity for small reads", async () => {
    await ingestEvents([makeEvent()], { db, windowStore });
    const rule = store.riskRules.find(r => r.code === "SHADOW_API_SENSITIVE_FLOW")!;
    rule.localOverrideJson = { severity: "high" };
    await ingestEvents([makeEvent({ findings: [phones] })], { db, windowStore });
    expect(store.riskFacts).toMatchObject([{ severity: "high" }]);
  });

  it.each([
    { authType: "none" }, { authType: "cookie" }, { statusCode: 403 }, { method: "POST" },

    { findings: [phones, { ...phones, dataType: "private_key", level: "L4" }] },
  ] satisfies Partial<IngestEvent>[])("separates shadow governance from exposure rules for %j", async (overrides) => {
    await ingestEvents([makeEvent({ findings: [phones], ...overrides })], { db, windowStore });
    const rule = store.riskRules.find(r => r.code === "SHADOW_API_SENSITIVE_FLOW");
    expect(store.riskFacts.find(f => f.ruleId === rule?.id)).toMatchObject({severity:"low",status:"observing"});
    if (overrides.authType === "none") expect(store.riskFacts.every(f=>f.status==="observing")).toBe(true);
    if (overrides.findings) expect(store.riskFacts.some(f=>f.status==="open")).toBe(true);
  });

  it("uses domain or non-loopback IP as the asset and keeps explicit ports on interfaces", async () => {
    const hosts = [
      " Example.COM. ", "example.com:6002", "example.com:6002", "example.com:3001",
      "api.example.com:6002", "192.0.2.10:6002", "[2001:db8::10]:8443",
      "[::ffff:192.0.2.10]:6002",
      "127.0.0.1:7001", "127.3.4.5:3001", "LOCALHOST.:31000", "svc.localhost",
      "[::1]:6002", "[::ffff:127.0.0.1]:6002", "0.0.0.0:6002", "[::]:443",
      "example.com:0", "example.com:65536", "http://example.com:6002",
    ];
    const result = await ingestEvents(hosts.map((host) => makeEvent({ host })), { db, windowStore });
    expect(result.processedEvents).toBe(hosts.length);
    expect(store.assets.map((asset) => asset.host)).toEqual([
      "example.com", "api.example.com", "192.0.2.10", "[2001:db8::10]",
    ]);
    const main = store.endpoints.filter((ep) => ep.assetId === store.assets[0].id);
    expect(main.map((ep) => [ep.observedPort, ep.hitCount])).toEqual([
      [0, 1], [6002, 2], [3001, 1],
    ]);
    expect(store.endpoints.filter((ep) => ep.assetId === store.assets[2].id)).toHaveLength(1);
  });

  it("drops only the reviewed management metadata and recognizes successful signed traffic", async () => {
    const base = "/custom-app/api/v1/internal/management";
    const monitor = `${base}/service-monitor`;
    const scheduler = `${base}/operations/content/scheduled`;
    const event = makeEvent({
      host: "tbtparent.me", authType: "none", rawPath: monitor, normalizedPath: monitor,
      maskedRequest: {
        queryKeys: [], maskedQuery: "", contentType: "application/json",
        headerKeys: ["x-management-key", "x-management-time", "x-management-nonce",
          "x-management-actor", "x-management-signature"],
      },
      maskedResponseSnippet: '{"requests":{"durationSum":1117.7386771390313}}',
      findings: [
        { direction: "header", jsonPath: "$.header.x-management-signature",
          dataType: "bank_card", level: "L4", matchedCount: 1, maskedSample: "3107****0696" },
        { direction: "header", jsonPath: "$.header.x-management-nonce",
          dataType: "cn_phone", level: "L3", matchedCount: 1, maskedSample: "132****3152" },
        { direction: "response_body", jsonPath: "$.requests.durationSum",
          dataType: "cn_phone", level: "L3", matchedCount: 1, maskedSample: "138****1234" },
      ],
    });
    await ingestEvents([
      event,
      { ...event, rawPath: scheduler, normalizedPath: scheduler, maskedResponseSnippet: "[]", findings: event.findings.slice(0,2) },
    ], { db, windowStore });

    expect(store.endpoints.map(({ authType, isShadow }) => ({ authType, isShadow }))).toEqual([
      { authType: "management_signature", isShadow: false },
      { authType: "management_signature", isShadow: false },
    ]);
    expect(store.sensitiveFields).toHaveLength(0);
    expect(store.riskFacts).toHaveLength(0);

    await ingestEvents([
      { ...event, host: "other.example" },
      { ...event, host: "tbtparent.me:6002" },
      { ...event, maskedRequest: { ...event.maskedRequest, headerKeys: ["x-management-signature"] } },
      { ...event, maskedResponseSnippet: '{"requests":{"durationSum":"138****1234"}}' },
      { ...event, maskedResponseSnippet: '{"privateKey":"[REDACTED_PRIVATE_KEY]"}', findings: [{
        direction: "response_body", jsonPath: "$.privateKey", dataType: "private_key",
        level: "L4", matchedCount: 1, maskedSample: "[REDACTED_PRIVATE_KEY]",
      }] },
    ], { db, windowStore });

    const reviewedEndpointId = store.endpoints[0].id;
    expect(store.endpoints.slice(2).every((item) => item.authType === "none")).toBe(true);
    expect(store.sensitiveFields.filter((item) => item.endpointId === reviewedEndpointId).map((item) => item.jsonPath))
      .toEqual(["$.header.x-management-signature", "$.header.x-management-nonce", "$.requests.durationSum", "$.privateKey"]);
    expect(store.riskFacts.filter((item) => item.endpointId === reviewedEndpointId).map((item) => {
      return store.riskRules.find((rule) => rule.id === item.ruleId)?.code;
    })).toEqual(["UNAUTH_SENSITIVE_PLAINTEXT", "SECRET_KEY_RESPONSE_LEAK"]);
  });

  it("keeps 404-only activity out of risks and groups repeated authorization failures", async () => {
    const start = Date.now() - 120_000;
    const probes = (host: string, first: number, count: number, offset = 0, statusCode = 403) =>
      Array.from({ length: count }, (_, index) => makeEvent({
        host,
        sourceIp: "192.0.2.10",
        rawPath: `/probe-${first + index}`,
        normalizedPath: `/probe-${first + index}`,
        statusCode,
        occurredAt: new Date(start + offset + index * 100).toISOString(),
      }));
    await ingestEvents(probes("first.example", 200, 30, 0, 404), { db, windowStore });
    await ingestEvents([
      ...probes("first.example", 0, 24),
      ...probes("second.example", 0, 1, 2_400),
    ], { db, windowStore });
    const probeRule = store.riskRules.find((rule) => rule.code === "AUTOMATED_REDTEAM_BURST");
    const probeFacts = () => store.riskFacts.filter((fact) => fact.ruleId === probeRule?.id);
    expect(probeFacts()).toHaveLength(0);

    await ingestEvents(probes("first.example", 24, 10, 2_500), { db, windowStore });
    expect(probeFacts()).toHaveLength(1);
    await ingestEvents(probes("first.example", 100, 30, 65_000), { db, windowStore });
    expect(probeFacts()).toHaveLength(2);
  });

  it("recognizes reviewed service routes and preserves detections outside their verified scope", async () => {
    const login = "/api/auth";
    const config = "/api/system/system-config";
    const preview = "/task-sprite/library/preview-sandbox/local.fixture/bundle/index.html";
    const passwordPolicy = {
      direction: "response_body", jsonPath: "$.data.password_policy", dataType: "password",
      level: "L4", matchedCount: 1, maskedSample: "[REDACTED_PASSWORD]",
    } as const;
    const body = makeEvent({
      host: "tbtparent.me", rawPath: config, normalizedPath: config, authType: "none",
      findings: [passwordPolicy], maskedResponseSnippet: '{"success":true,"data":{"password_policy":"standard"}}',
    });
    await ingestEvents([
      { ...body, method: "POST", rawPath: login, normalizedPath: login, findings: [] },
      body,
      { ...body, rawPath: preview, normalizedPath: preview, findings: [{
        ...passwordPolicy, jsonPath: "$raw", dataType: "cn_phone", level: "L3",
      }] },
      { ...body, host: "other.example" },
      { ...body, host: "tbtparent.me:6002" },
      { ...body, maskedResponseSnippet: '{"success":true,"data":{"password_policy":"unexpected"}}' },
    ], { db, windowStore });

    expect(store.endpoints[0].isShadow).toBe(false);
    expect(store.endpoints[1].isShadow).toBe(false);
    expect(store.endpoints[2].authType).toBe("signed_link");
    expect(store.sensitiveFields.filter(field => field.endpointId === store.endpoints[1].id))
      .toEqual([expect.objectContaining({ jsonPath: "$.data.password_policy", hitCount: 1 })]);
    const unauthRuleId = store.riskRules.find(rule => rule.code === "UNAUTH_SENSITIVE_PLAINTEXT")?.id;
    const unauth = store.riskFacts.filter(fact => fact.ruleId === unauthRuleId);
    // A known policy value stays metadata across hosts and ports. A changed value retains evidence.
    expect(unauth.map(fact => fact.endpointId)).toEqual([store.endpoints[1].id]);
  });

  it("keeps the reviewed PUT password policy out of risk facts and still reports separate secrets", async () => {
    const path = "/api/system/system-config";
    const policy = {
      direction: "response_body", jsonPath: "$.data.password_policy", dataType: "password",
      level: "L4", matchedCount: 1, maskedSample: "[REDACTED_PASSWORD]",
    } as const;
    const event = makeEvent({
      host: "tbtparent.me", method: "PUT", rawPath: path, normalizedPath: path, authType: "bearer",
      findings: [policy], maskedResponseSnippet: '{"data":{"password_policy":"[REDACTED_PASSWORD]"}}',
      ephemeralRaw: { responseBody: '{"data":{"password_policy":"standard"}}' },
    });
    const result = await ingestEvents([event], { db, windowStore });
    expect(result.factsTriggered).toBe(0);
    expect(store.sensitiveFields).toHaveLength(0);

    await ingestEvents([{ ...event, findings: [policy, { ...policy, jsonPath: "$.data.client_secret", dataType: "secret_key" }] }], { db, windowStore });
    const leakRule = store.riskRules.find(rule => rule.code === "SECRET_KEY_RESPONSE_LEAK");
    expect(store.riskFacts).toContainEqual(expect.objectContaining({ ruleId: leakRule?.id, occurrenceCount: 1 }));
    expect(store.factEvidences.every(row => !(row.matchedPaths as string[]).includes(policy.jsonPath))).toBe(true);

    await ingestEvents([{ ...event, ephemeralRaw: { responseBody: '{"data":{"password_policy":"unexpected"}}' } }], { db, windowStore });
    expect(store.riskFacts).toContainEqual(expect.objectContaining({ ruleId: leakRule?.id, occurrenceCount: 2 }));
  });

  it("counts unique phones across response fields and requires evidence from legacy Agents", async () => {
    const rows = Array.from({ length: 20 }, () => ({ userPhone: "19900000000", visitorPhone: "19900000000" }));
    const responseBody = JSON.stringify({ records: rows });
    const event = makeEvent({
      authType: "bearer", responseBytes: Buffer.byteLength(responseBody),
      findings: ["$.records[*].userPhone", "$.records[*].visitorPhone"].map(jsonPath => ({
        direction: "response_body", jsonPath, dataType: "cn_phone", level: "L3", matchedCount: 20,
        maskedSample: "199****0000",
      })),
    });
    const options = { db, windowStore };
    const bulkFacts = () => store.riskFacts.filter(fact => fact.ruleId === store.riskRules.find(rule => rule.code === "BULK_SENSITIVE_EXPORT")?.id);
    await ingestEvents([
      { ...event, responseDistinctPhoneCount: 1 },
      { ...event, ephemeralRaw: { responseBody } },
      { ...event, ephemeralRaw: { responseSnippet: responseBody.slice(0, 110), truncated: true } },
      event,
    ], options);
    expect(bulkFacts()).toHaveLength(0);
    await ingestEvents([{ ...event, responseDistinctPhoneCount: 20 }], options);
    expect(bulkFacts()).toEqual([expect.objectContaining({ occurrenceCount: 1, maxAffectedRecords: 20 })]);

    const secret = { direction: "response_body", dataType: "secret_key", level: "L4", matchedCount: 19,
      jsonPath: "$.secrets[*]", maskedSample: "[REDACTED]" } as const;
    await ingestEvents([{ ...event, findings: [...event.findings, secret], responseDistinctPhoneCount: 1 }], options);
    expect(bulkFacts()).toEqual([expect.objectContaining({ occurrenceCount: 1, maxAffectedRecords: 20 })]);
    await ingestEvents([{...event, findings:[{...secret,matchedCount:20}],
      responseValueHashes:Array.from({length:20},(_,i)=>i.toString(16).padStart(32,"0"))}],options);
    expect(bulkFacts()).toEqual([expect.objectContaining({occurrenceCount:2,maxAffectedRecords:20})]);
  });

  it("closes only reviewed response fields on the expected successful route", async () => {
    const token = {
      direction: "response_body", jsonPath: "$.data.token", dataType: "jwt",
      level: "L4", matchedCount: 1, maskedSample: "[REDACTED]",
    } as const;
    const event = makeEvent({
      host: "verified.example", method: "POST", rawPath: "/api/public/receipt", normalizedPath: "/api/public/receipt",
      authType: "none", findings: [], maskedResponseSnippet: '{"success":true}',
    });
    await ingestEvents([event], { db, windowStore });
    const rule = store.riskRules.find((item) => item.code === "UNAUTH_SENSITIVE_PLAINTEXT")!;
    rule.ruleConfigJson = { reviewedSuccessResponses: [{
      host: "verified.example", method: "POST", path: "/api/public/receipt", marker: "success_true",
      fields: [{ path: "$.data.token", type: "jwt" }],
    }] };
    await ingestEvents([{ ...event, findings: [token] }], { db, windowStore });
    expect(store.riskFacts.some((fact) => fact.ruleId === rule.id)).toBe(false);
    for (const unexpected of [
      { ...event, host: "other.example", findings: [token] },
      { ...event, statusCode: 401, findings: [token] },
      { ...event, maskedResponseSnippet: '{"success":false}', findings: [token] },
      { ...event, findings: [{ ...token, matchedCount: 2 }] },
      { ...event, findings: [token, { ...token, jsonPath: "$.password", dataType: "password" }] },
    ] as IngestEvent[]) {
      await ingestEvents([unexpected], { db, windowStore });
    }
    const factIds = store.riskFacts.filter((fact) => fact.ruleId === rule.id).map((fact) => fact.id);
    expect(store.factEvidences.filter((evidence) => factIds.includes(evidence.factId))).toHaveLength(5);
  });

  it("requires a sensitive response finding for the unauthenticated disclosure rule", async () => {
    const requestMatch = {
      direction: "header", jsonPath: "$.header.x-management-signature", dataType: "bank_card",
      level: "L4", matchedCount: 1, maskedSample: "[REDACTED]",
    } as const;
    const event = makeEvent({ authType: "none", findings: [requestMatch] });
    await ingestEvents([event], { db, windowStore });
    const rule = store.riskRules.find((rule) => rule.code === "UNAUTH_SENSITIVE_PLAINTEXT");
    expect(rule).toBeDefined();
    expect(store.riskFacts.some((fact) => fact.ruleId === rule?.id)).toBe(false);

    await ingestEvents([{ ...event, findings: [
      requestMatch, { ...requestMatch, direction: "response_body", jsonPath: "$.card" },
    ] }], { db, windowStore });
    const fact = store.riskFacts.find((fact) => fact.ruleId === rule?.id);
    expect(fact).toBeDefined();
    expect(store.factEvidences.find((evidence) => evidence.factId === fact?.id)?.matchedPaths).toEqual(["$.card"]);
  });

  it("auto-infers shadow Asset, ApiEndpoint, SensitiveField and merges metrics/keys", async () => {
    const res = await ingestEvents(
      [
        makeEvent({
          authType: "none",
          statusCode: 200,
          responseBytes: 400,
          requestKeys: ["$.a"],
          responseKeys: ["$.phone"],
          findings: [
            {
              direction: "response_body",
              jsonPath: "$.phone",
              dataType: "cn_phone",
              level: "L3",
              matchedCount: 2,
              maskedSample: "138****5678",
            },
          ],
        }),
        makeEvent({
          occurredAt: "2026-12-06T10:00:10.000Z",
          authType: "bearer",
          statusCode: 201,
          responseBytes: 800,
          requestKeys: ["$.b"],
          responseKeys: ["$.email"],
          findings: [
            {
              direction: "response_body",
              jsonPath: "$.phone",
              dataType: "cn_phone",
              level: "L3",
              matchedCount: 5,
              maskedSample: "138****5678",
            },
          ],
        }),
      ],
      { db, windowStore, agentId: "agent_1" }
    );

    expect(res.processedEvents).toBe(2);
    expect(store.assets).toHaveLength(1);
    expect(store.assets[0].status).toBe("shadow");
    expect(store.endpoints).toHaveLength(1);
    expect(store.endpoints[0].isShadow).toBe(true);
    expect(store.endpoints[0].hitCount).toBe(2);
    expect(store.endpoints[0].avgResponseBytes).toBe(600);
    expect(store.endpoints[0].authType).toBe("bearer");
    expect(store.endpoints[0].statusCodesJson).toEqual({ "200": 1, "201": 1 });
    expect(store.endpoints[0].requestKeysJson).toEqual(["$.a", "$.b"]);
    expect(store.endpoints[0].responseKeysJson).toEqual(["$.phone", "$.email"]);

    expect(store.sensitiveFields).toHaveLength(1);
    expect(store.sensitiveFields[0].maxBatchCount).toBe(5);
    expect(store.sensitiveFields[0].hitCount).toBe(2);
  });

  it("triggers all 8 built-in rules accurately (including 60s sliding windows for IDOR and REDTEAM)", async () => {
    const baseMs = Date.parse("2026-12-06T12:00:00.000Z");

    // Event covering rules 1-6:
    // UNAUTH_SENSITIVE_PLAINTEXT, BULK_SENSITIVE_EXPORT, QUERY_SENSITIVE_LEAK,
    // SECRET_KEY_RESPONSE_LEAK, SHADOW_API_SENSITIVE_FLOW, EXCESSIVE_PII_EXPOSURE
    await ingestEvents(
      [
        makeEvent({
          occurredAt: new Date(baseMs).toISOString(),
          authType: "none",
          responseDistinctPhoneCount: 10,
          responseValueHashes:Array.from({length:32},(_,i)=>i.toString(16).padStart(32,"0")),
          findings: [
            {
              direction: "response_body",
              jsonPath: "$.items[*].idCard",
              dataType: "china_id_card",
              level: "L4",
              matchedCount: 20,
              maskedSample: "110*************14",
            },
            {
              direction:"response_body",jsonPath:"$.items[*].card",dataType:"bank_card",
              level:"L4",matchedCount:1,maskedSample:"[REDACTED]",
            },
            {
              direction: "response_body",
              jsonPath: "$.items[*].phone",
              dataType: "cn_phone",
              level: "L3",
              matchedCount: 10,
              maskedSample: "138****5678",
            },
            {
              direction: "response_body",
              jsonPath: "$.config.aliyunAk",
              dataType: "aliyun_ak",
              level: "L4",
              matchedCount: 1,
              maskedSample: "LTAI************Cd",
            },
            {
              direction: "query",
              jsonPath: "$.query.phone",
              dataType: "cn_phone",
              level: "L3",
              matchedCount: 1,
              maskedSample: "138****5678",
            },
          ],
        }),
      ],
      { db, windowStore }
    );

    const ruleCodeById = new Map(store.riskRules.map((r) => [r.id as string, r.code as string]));
    const firedCodes = new Set(store.riskFacts.map((f) => ruleCodeById.get(f.ruleId as string)));

    expect(firedCodes.has("UNAUTH_SENSITIVE_PLAINTEXT")).toBe(true);
    expect(firedCodes.has("BULK_SENSITIVE_EXPORT")).toBe(true);
    expect(firedCodes.has("QUERY_SENSITIVE_LEAK")).toBe(true);
    expect(firedCodes.has("SECRET_KEY_RESPONSE_LEAK")).toBe(true);
    expect(firedCodes.has("SHADOW_API_SENSITIVE_FLOW")).toBe(true);
    expect(firedCodes.has("EXCESSIVE_PII_EXPOSURE")).toBe(true);
    expect(firedCodes.has("IDOR_TRAVERSAL_BURST")).toBe(false);
    expect(firedCodes.has("AUTOMATED_REDTEAM_BURST")).toBe(false);

    // Rule 7: IDOR_TRAVERSAL_BURST (>= 30 distinct idTokenSample within 60s on {id} endpoint returning sensitive data)
    const idorEvents: IngestEvent[] = [];
    for (let i = 1; i <= 29; i += 1) {
      idorEvents.push(
        makeEvent({
          occurredAt: new Date(baseMs + i * 1000).toISOString(),
          normalizedPath: "/api/v1/profiles/{id}",
          rawPath: `/api/v1/profiles/${1000 + i}`,
          idTokenSample: `id_tok_${i}`,
          actorHash: "act_idor_attacker",
          sourceIp: "10.20.0.99",
          findings: [
            {
              direction: "response_body",
              jsonPath: "$.email",
              dataType: "email",
              level: "L2",
              matchedCount: 1,
              maskedSample: "al***@corp.local",
            },
          ],
        })
      );
    }
    await ingestEvents(idorEvents, { db, windowStore });
    expect(
      store.riskFacts.some((f) => ruleCodeById.get(f.ruleId as string) === "IDOR_TRAVERSAL_BURST")
    ).toBe(false);

    // 30th distinct ID within 60s triggers IDOR_TRAVERSAL_BURST
    await ingestEvents(
      [
        makeEvent({
          occurredAt: new Date(baseMs + 30_000).toISOString(),
          normalizedPath: "/api/v1/profiles/{id}",
          rawPath: "/api/v1/profiles/1030",
          idTokenSample: "id_tok_30",
          actorHash: "act_idor_attacker",
          sourceIp: "10.20.0.99",
          findings: [
            {
              direction: "response_body",
              jsonPath: "$.email",
              dataType: "email",
              level: "L2",
              matchedCount: 1,
              maskedSample: "al***@corp.local",
            },
          ],
        }),
      ],
      { db, windowStore }
    );
    expect(
      store.riskFacts.some((f) => ruleCodeById.get(f.ruleId as string) === "IDOR_TRAVERSAL_BURST")
    ).toBe(true);

    // Rule 8: AUTOMATED_REDTEAM_BURST (>= 25 probes of 401/403 within 60s from same sourceIp)
    const probeEvents: IngestEvent[] = [];
    const statuses = [401, 403];
    for (let i = 0; i < 24; i += 1) {
      probeEvents.push(
        makeEvent({
          occurredAt: new Date(baseMs + i * 1000).toISOString(),
          normalizedPath: `/admin/probe-${i}`,
          rawPath: `/admin/probe-${i}`,
          statusCode: statuses[i % 2],
          sourceIp: "198.51.100.77",
          actorHash: "",
          findings: [],
        })
      );
    }
    await ingestEvents(probeEvents, { db, windowStore });
    expect(
      store.riskFacts.some((f) => ruleCodeById.get(f.ruleId as string) === "AUTOMATED_REDTEAM_BURST")
    ).toBe(false);

    // 25th probe triggers AUTOMATED_REDTEAM_BURST
    await ingestEvents(
      [
        makeEvent({
          occurredAt: new Date(baseMs + 25_000).toISOString(),
          normalizedPath: "/admin/probe-25",
          rawPath: "/admin/probe-25",
          statusCode: 403,
          sourceIp: "198.51.100.77",
          actorHash: "",
          findings: [],
        }),
      ],
      { db, windowStore }
    );
    expect(
      store.riskFacts.some((f) => ruleCodeById.get(f.ruleId as string) === "AUTOMATED_REDTEAM_BURST")
    ).toBe(true);
  });

  it("respects IngestWhitelist across global, asset, endpoint, and rule scopes", async () => {
    // Whitelist rule SHADOW_API_SENSITIVE_FLOW globally by rule scope
    store.whitelists.push({
      id: "wl_1",
      scope: "rule",
      assetId: null,
      endpointId: null,
      ruleCode: "SHADOW_API_SENSITIVE_FLOW",
      jsonPath: null,
      reason: "Staging shadow test",
    });

    const first = await ingestEvents(
      [
        makeEvent({
          authType: "none",
          findings: [
            {
              direction: "response_body",
              jsonPath: "$.phone",
              dataType: "cn_phone",
              level: "L3",
              matchedCount: 1,
              maskedSample: "138****5678",
            },
          ],
        }),
      ],
      { db, windowStore }
    );

    const ruleCodeById = new Map(store.riskRules.map((r) => [r.id as string, r.code as string]));
    const codes = store.riskFacts.map((f) => ruleCodeById.get(f.ruleId as string));
    expect(codes).toContain("UNAUTH_SENSITIVE_PLAINTEXT");
    expect(codes).not.toContain("SHADOW_API_SENSITIVE_FLOW");
    expect(first.skippedByWhitelist).toBe(1);

    // Add asset-scoped whitelist and verify subsequent hits are skipped
    store.whitelists.push({
      id: "wl_2",
      scope: "asset",
      assetId: store.assets[0].id as string,
      endpointId: null,
      ruleCode: null,
      jsonPath: null,
      reason: "Asset exempted",
    });

    const beforeCount = store.riskFacts[0].occurrenceCount as number;
    const second = await ingestEvents(
      [
        makeEvent({
          authType: "none",
          findings: [
            {
              direction: "response_body",
              jsonPath: "$.phone",
              dataType: "cn_phone",
              level: "L3",
              matchedCount: 1,
              maskedSample: "138****5678",
            },
          ],
        }),
      ],
      { db, windowStore }
    );
    expect(second.skippedByWhitelist).toBe(2);
    expect(store.riskFacts[0].occurrenceCount).toBe(beforeCount);
  });

  it("reopens fixed facts with reopenCount+1 and preserves false_positive/accepted statuses", async () => {
    const ev = makeEvent({
      authType: "none", statusCode:403,
      findings: [
        {
          direction: "response_body",
          jsonPath: "$.user.idNumber",
          dataType: "china_id_card",
          level: "L4",
          matchedCount: 2,
          maskedSample: "[REDACTED_ID]",
        },
      ],
    });

    await ingestEvents([ev], { db, windowStore });
    const ruleCodeById = new Map(store.riskRules.map((r) => [r.id as string, r.code as string]));
    const unauthFact = store.riskFacts.find(
      (f) => ruleCodeById.get(f.ruleId as string) === "UNAUTH_SENSITIVE_PLAINTEXT"
    )!;
    const shadowFact = store.riskFacts.find(
      (f) => ruleCodeById.get(f.ruleId as string) === "SHADOW_API_SENSITIVE_FLOW"
    )!;

    // Mark one fixed and one false_positive
    unauthFact.status = "fixed";
    shadowFact.status = "false_positive";

    const res = await ingestEvents(
      [
        makeEvent({
          ...ev,
          occurredAt: "2026-12-06T10:05:00.000Z",
        }),
      ],
      { db, windowStore }
    );

    expect(res.factsReopened).toBe(1);
    expect(unauthFact.status).toBe("reopened");
    expect(unauthFact.reopenCount).toBe(1);
    expect(unauthFact.occurrenceCount).toBe(2);

    // false_positive is never resurrected or mutated by subsequent hits
    expect(shadowFact.status).toBe("false_positive");
    expect(shadowFact.occurrenceCount).toBe(1);
  });

  it("retains recent 20 evidences plus the peak sample when fact evidences exceed 20", async () => {
    const baseMs = Date.parse("2026-12-06T11:00:00.000Z");
    // Only trigger QUERY_SENSITIVE_LEAK (bearer + L2 email in query -> only 1 rule fires)
    const batch: IngestEvent[] = [];
    for (let i = 0; i < 25; i += 1) {
      batch.push(
        makeEvent({
          occurredAt: new Date(baseMs + i * 1000).toISOString(),
          authType: "bearer",
          findings: [
            {
              direction: "query",
              jsonPath: "$.query.email",
              dataType: "email",
              level: "L2",
              // Put peak sample at index 0 (oldest) so it falls outside recent 20
              matchedCount: i === 0 ? 99 : 1,
              maskedSample: "al***@example.com",
            },
          ],
        })
      );
    }

    await ingestEvents(batch, { db, windowStore });
    expect(store.riskFacts).toHaveLength(1);
    const factId = store.riskFacts[0].id as string;
    const kept = store.factEvidences.filter((e) => e.factId === factId);

    // 20 recent + 1 peak = 21
    expect(kept.length).toBe(21);
    expect(kept.some((e) => e.matchedCount === 99)).toBe(true);
  });

  it("maintains GraphEdge relations (EXPOSES, FLOWS_DATA, HAS_FACT, REFERENCES, CALLED) and ranks priority scores", async () => {
    await ingestEvents(
      [
        makeEvent({
          authType: "none",
          findings: [
            {
              direction: "response_body",
              jsonPath: "$.idCard",
              dataType: "china_id_card",
              level: "L4",
              matchedCount: 5,
              maskedSample: "110*************14",
            },
          ],
        }),
      ],
      { db, windowStore }
    );

    const relations = new Set(store.graphEdges.map((e) => e.relation));
    expect(relations.has("EXPOSES")).toBe(true);
    expect(relations.has("FLOWS_DATA")).toBe(true);
    expect(relations.has("HAS_FACT")).toBe(true);
    expect(relations.has("REFERENCES")).toBe(true);
    expect(relations.has("CALLED")).toBe(true);

    const highRiskScore = computePriorityScore({
      severity: "critical",
      exposure: "public",
      environment: "prod",
      authType: "none",
      isShadow: true,
      inTheWild: true,
      maxAffectedRecords: 120,
      occurrenceCount: 15,
      reopenCount: 1,
    });
    const lowRiskScore = computePriorityScore({
      severity: "low",
      exposure: "internal",
      environment: "staging",
      authType: "bearer",
      isShadow: false,
      inTheWild: false,
      maxAffectedRecords: 1,
      occurrenceCount: 1,
      reopenCount: 0,
    });

    expect(highRiskScore).toBeGreaterThan(lowRiskScore);
    expect(highRiskScore).toBeLessThanOrEqual(100);
    expect(lowRiskScore).toBeGreaterThanOrEqual(0);
  });

  it("enforces defense-in-depth second-pass sanitization so zero plaintext secrets reach FactEvidence", async () => {
    const rawIdCard = "110101199003074514";
    const rawPhone = "13987654321";
    const rawAk = "LTAI5t9XyZ1234567890AbCd";
    const rawPassword = "PlaintextDbPassword!99";

    await ingestEvents(
      [
        makeEvent({
          authType: "none",
          findings: [
            {
              direction: "response_body",
              jsonPath: "$.idCard",
              dataType: "china_id_card",
              level: "L4",
              matchedCount: 1,
              // Simulate a buggy/untrusted agent sending raw plaintext!
              maskedSample: rawIdCard,
            },
            {
              direction: "response_body",
              jsonPath: "$.password",
              dataType: "password",
              level: "L4",
              matchedCount: 1,
              maskedSample: rawPassword,
            },
          ],
          maskedRequest: {
            queryKeys: ["phone", "password"],
            headerKeys: [],
            maskedQuery: `phone=${rawPhone}&password=${rawPassword}`,
            contentType: "application/json",
          },
          maskedResponseSnippet: JSON.stringify({
            idCard: rawIdCard,
            phone: rawPhone,
            ak: rawAk,
            password: rawPassword,
          }),
        }),
      ],
      { db, windowStore }
    );

    expect(store.factEvidences.length).toBeGreaterThan(0);
    const serializedEvidences = JSON.stringify(store.factEvidences);

    expect(serializedEvidences).not.toContain(rawIdCard);
    expect(serializedEvidences).not.toContain(rawPhone);
    expect(serializedEvidences).not.toContain(rawAk);
    expect(serializedEvidences).not.toContain(rawPassword);
  });
});

it("filters an older Agent's mirrored cache-buster matches before creating risk facts", async () => {
  const { db, store } = createMockDb();
  const number = "6000000000000000004";
  const event: IngestEvent = {
    occurredAt: new Date().toISOString(), host: "fixture.example", method: "POST",
    rawPath: "/", normalizedPath: "/", statusCode: 404, authType: "none",
    responseBytes: 0, sourceIp: "", actorHash: "",
    maskedResponseSnippet: "", requestKeys: [], responseKeys: [],
    maskedRequest: { queryKeys: ["_cb"], headerKeys: ["origin"], maskedQuery: "", contentType: "" },
    securitySignals: [],
    findings: [
      { direction: "query", jsonPath: "$.query._cb", dataType: "bank_card", level: "L4", matchedCount: 1, maskedSample: "" },
      { direction: "header", jsonPath: "$.header.origin", dataType: "bank_card", level: "L4", matchedCount: 1, maskedSample: "" },
    ],
    ephemeralRaw: { queryString: `_cb=${number}`, requestHeaders: { Origin: `https://fixture.example?_cb=${number}` } },
  };
  await ingestEvents([event], { db });
  expect(store.riskFacts).toEqual([]);
  expect(store.sensitiveFields).toEqual([]);

  await ingestEvents([{
    ...event,
    findings: [{ direction: "query", jsonPath: "$.query.cardNumber", dataType: "bank_card",
      level: "L4", matchedCount: 1, maskedSample: "" }],
    ephemeralRaw: undefined,
  }], { db });
  expect(store.riskFacts.length).toBeGreaterThan(0);
  expect(store.sensitiveFields.map(field => field.jsonPath)).toEqual(["$.query.cardNumber"]);
});

it("persists direct ephemeralRaw in unified network mode and skips duplicate 2-step riskPacket receipt", async () => {
  const { db, store } = createMockDb();
  const savedRaw: Array<{ id: string; payload: unknown }> = [];
  const customStore = {
    ...store,
    saveEncryptedRawEvidence: async (evidenceId: string, payload: unknown) => {
      savedRaw.push({ id: evidenceId, payload });
    },
  };
  const now = new Date();
  store.assets.push({
    id: "asset_unified_1",
    host: "shop.example.test",
    status: "shadow",
    environment: "unknown",
    exposure: "unknown",
    inventoryExcluded: false,
    firstSeenAt: now,
    lastSeenAt: now,
  });
  const unifiedDb = {
    ...db,
    $queryRaw: async () => [{ category: null, firstVisitAt: null, lastVisitAt: null }],
    $executeRaw: async () => 0,
    apiVisit: {
      findFirst: async () => null,
      findMany: async () => [],
      create: async ({ data }: { data: Record<string, unknown> }) => ({ id: "visit_1", ...data }),
      update: async () => ({}),
      deleteMany: async () => ({ count: 0 }),
      count: async () => 0,
    },
  } as unknown as typeof db;
  const baseEvent: IngestEvent = {
    occurredAt: now.toISOString(),
    host: "shop.example.test",
    method: "POST",
    rawPath: "/shop/checkout",
    normalizedPath: "/shop/checkout",
    statusCode: 200,
    authType: "none",
    responseBytes: 128,
    sourceIp: "10.0.0.8",
    actorHash: "act_unified_test",
    maskedResponseSnippet: '{"mobile":"138****8000"}',
    requestKeys: ["$.orderId"],
    responseKeys: ["$.mobile"],
    maskedRequest: { queryKeys: [], headerKeys: ["host"], maskedQuery: "", contentType: "application/json" },
    securitySignals: [],
    hasPacket: true,
    findings: [
      { direction: "response_body", jsonPath: "$.mobile", dataType: "cn_phone", level: "L3", matchedCount: 1, maskedSample: "138****8000" },
    ],
  };

  // 1. With ephemeralRaw: saves full unredacted payload directly and does NOT queue a 2-step riskPacket receipt
  const businessWithRaw: Array<{ index: number; id: string; packet?: boolean }> = [];
  await ingestEvents(
    [
      {
        ...baseEvent,
        ephemeralRaw: {
          requestLine: "POST /shop/checkout HTTP/1.1",
          requestHeaders: { Host: "shop.example.test", Cookie: "sid=raw_cookie" },
          requestBody: '{"orderId":"ORD-1"}',
          responseStatus: 200,
          responseBody: '{"mobile":"13800138000"}',
        },
      },
    ],
    {
      db: unifiedDb,
      store: customStore,
      agentId: "agt_unified_1",
      unifiedSource: "network",
      businessRequests: businessWithRaw,
      packetScope: () => true,
    }
  );
  expect(savedRaw.length).toBeGreaterThan(0);
  expect(savedRaw).toHaveLength(store.factEvidences.length);
  for (const saved of savedRaw) {
    expect(saved.payload).toMatchObject({
      requestLine: "POST /shop/checkout HTTP/1.1",
      responseBody: '{"mobile":"13800138000"}',
    });
  }
  expect(businessWithRaw).toEqual([]);
  for (const ev of store.factEvidences) {
    const meta = ev.maskedRequestJson as Record<string, unknown>;
    expect(meta.businessPendingUntil).toBeUndefined();
    expect(meta.packetPending).toBeUndefined();
  }

  // 2. Without ephemeralRaw: still requests the existing 2-step riskPacket receipt
  const beforeCount = store.factEvidences.length;
  const businessWithoutRaw: Array<{ index: number; id: string; packet?: boolean }> = [];
  await ingestEvents([baseEvent], {
    db: unifiedDb,
    store: customStore,
    agentId: "agt_unified_1",
    unifiedSource: "network",
    businessRequests: businessWithoutRaw,
    packetScope: () => true,
  });
  expect(businessWithoutRaw.length).toBeGreaterThan(0);
  expect(businessWithoutRaw).toHaveLength(store.factEvidences.length - beforeCount);
  for (const req of businessWithoutRaw) {
    expect(req).toMatchObject({ index: 0, packet: true });
  }
});
