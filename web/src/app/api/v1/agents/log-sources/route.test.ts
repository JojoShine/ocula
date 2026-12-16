import { randomUUID } from "node:crypto";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { createSessionToken, generateAgentToken, getAdminCredentials, SESSION_COOKIE_NAME } from "@/lib/auth";

const { db } = vi.hoisted(() => ({
  db: {
    agentNode: { findUnique: vi.fn(), update: vi.fn(), updateMany:vi.fn() },
    agentLogSourceProbe: { createMany:vi.fn(), findUnique: vi.fn(), upsert: vi.fn(), updateMany: vi.fn() },
    auditLog: { create: vi.fn() },
  },
}));
vi.mock("@/lib/prisma", () => ({ default: db }));

import { GET, PATCH, POST } from "./route";
import { POST as heartbeat } from "../heartbeat/route";

const base = "http://console.test/api/v1/agents";
const agentToken = generateAgentToken();
const requestId = randomUUID();

function adminRequest(url: string, data?: object) {
  const cookie = createSessionToken(getAdminCredentials().username);
  return new Request(url, {
    method: data ? "POST" : "GET",
    headers: { cookie: `${SESSION_COOKIE_NAME}=${cookie}`, "content-type": "application/json" },
    body: data ? JSON.stringify(data) : undefined,
  });
}

function heartbeatRequest(data: object, token = agentToken.token) {
  return new Request(`${base}/heartbeat`, {
    method: "POST",
    headers: { authorization: `Bearer ${token}`, "content-type": "application/json" },
    body: JSON.stringify(data),
  });
}

describe("Agent log sources", () => {
  beforeEach(() => {
    vi.resetAllMocks();
    db.agentNode.findUnique.mockResolvedValue({
      id: "agent-1",
      status: "active",
      tokenHash: agentToken.tokenHash,
      lastHeartbeatAt: new Date(),
      statsJson: { logSources: true },
    });
    db.agentLogSourceProbe.findUnique.mockResolvedValue({
      requestId,
      action: "verify",
      path: "/var/log/nginx/access.log",
      result: null,
      expiresAt: new Date(Date.now() + 60000),
    });
  });

  it("requires an admin session, an absolute path, and an available Agent", async () => {
    expect((await POST(new Request(`${base}/log-sources`, { method: "POST" }))).status).toBe(401);
    expect((await POST(adminRequest(`${base}/log-sources`, {
      agentId: "agent-1", action: "verify", path: "logs/access.log",
    }))).status).toBe(400);
    db.agentNode.findUnique.mockResolvedValue({ status: "active", lastHeartbeatAt: new Date(), statsJson: {} });
    expect((await POST(adminRequest(`${base}/log-sources`, { agentId: "agent-1", action: "discover" }))).status).toBe(409);
    expect(db.agentLogSourceProbe.upsert).not.toHaveBeenCalled();
  });

  it("queues a read-only task and delivers it through the selected Agent heartbeat", async () => {
    const res = await POST(adminRequest(`${base}/log-sources`, {
      agentId: "agent-1", action: "verify", path: "/var/log/nginx/access.log",
    }));
    expect(res.status).toBe(202);
    expect(db.agentLogSourceProbe.upsert).toHaveBeenCalledWith(expect.objectContaining({
      where: { agentId: "agent-1" }, create: expect.objectContaining({ action: "verify", path: "/var/log/nginx/access.log" }),
    }));
    const response = await heartbeat(heartbeatRequest({ stats: { logSources: true } }));
    await expect(response.json()).resolves.toEqual({
      ok: true, logSourceProbe: { id: requestId, action: "verify", path: "/var/log/nginx/access.log" },
    });
    expect(db.agentLogSourceProbe.findUnique).toHaveBeenCalledWith({ where: { agentId: "agent-1" } });
  });

  it("rejects raw log data and attaches completed results to the authenticated Agent and matching request", async () => {
    const verification = { status: "verified", format: "combined", sampledLines: 2, matchedLines: 2 };
    const result = { id: requestId, action: "verify", verification };
    expect((await heartbeat(heartbeatRequest({ logSourceResult: result }, "invalid-token"))).status).toBe(401);
    expect((await heartbeat(heartbeatRequest({
      logSourceResult: { ...result, verification: { ...verification, rawLine: "a secret" } },
    }))).status).toBe(400);
    expect(db.agentLogSourceProbe.updateMany).not.toHaveBeenCalled();
    expect((await heartbeat(heartbeatRequest({ logSourceResult: result }))).status).toBe(200);
    expect(db.agentLogSourceProbe.updateMany).toHaveBeenCalledWith(expect.objectContaining({
      where: expect.objectContaining({ agentId: "agent-1", requestId, action: "verify" }),
      data: { result },
    }));

    db.agentLogSourceProbe.findUnique.mockResolvedValue({
      requestId, result, expiresAt: new Date(Date.now() + 60000),
    });
    const read = await GET(adminRequest(`${base}/log-sources?agentId=agent-1&requestId=${requestId}`));
    await expect(read.json()).resolves.toEqual({ status: "completed", result });
  });

  it("starts and stops only the verified source for a logs Agent", async () => {
    const url = `${base}/log-sources`;
    const command = (data: object) => new Request(adminRequest(url, data), { method: "PATCH" });
    const start = { agentId: "agent-1", action: "start", requestId };
    expect((await PATCH(command(start))).status).toBe(409);

    const source = { path: "/var/log/nginx/access.log", startAtEnd: true, host: "example.test" };
    db.agentNode.findUnique.mockResolvedValue({
      id: "agent-1", status: "active", tokenHash: agentToken.tokenHash, mode: "logs", logCollection: source,
    });
    expect((await PATCH(command(start))).status).toBe(409);
    db.agentLogSourceProbe.findUnique.mockResolvedValue({
      requestId, source, result: {
        id: requestId, action: "verify",
        verification: { status: "verified", format: "combined", sampledLines: 2, matchedLines: 2 },
      },
      expiresAt: new Date(Date.now() + 60000),
    });
    expect((await PATCH(command(start))).status).toBe(200);
    expect(db.agentNode.update).toHaveBeenCalledWith({ where: { id: "agent-1" }, data: { logCollection: source } });
    const pulse = await heartbeat(heartbeatRequest({ mode: "logs", stats: { logSources: true } }));
    await expect(pulse.json()).resolves.toEqual({ ok: true, logCollection: source });
    expect((await PATCH(command({ agentId: "agent-1", action: "stop" }))).status).toBe(200);
  });

  it("keeps old Agent heartbeats compatible and rejects expired probe delivery", async () => {
    const legacy = await heartbeat(heartbeatRequest({ stats: { sentEvents: 3 } }));
    await expect(legacy.json()).resolves.toEqual({ ok: true });
    expect(db.agentLogSourceProbe.findUnique).not.toHaveBeenCalled();
    db.agentLogSourceProbe.findUnique.mockResolvedValue({
      requestId, action: "discover", result: null, expiresAt: new Date(Date.now() - 1000),
    });
    const expired = await heartbeat(heartbeatRequest({ stats: { logSources: true } }));
    await expect(expired.json()).resolves.toEqual({ ok: true });
  });

  it("schedules discovery for smart logs nodes without overwriting pending verification",async()=>{
    const stats={smartLogs:true,logSources:true};
    const agent={id:"agent-1",status:"active",mode:"logs",tokenHash:agentToken.tokenHash,statsJson:stats};
    db.agentNode.findUnique.mockResolvedValue(agent);
    const pulse=()=>heartbeat(heartbeatRequest({mode:"logs",stats}));
    expect((await (await pulse()).json()).logSourceProbe.action).toBe("verify");
    db.agentLogSourceProbe.findUnique.mockResolvedValue(null);
    db.agentLogSourceProbe.createMany.mockResolvedValue({count:1});
    const next=await (await pulse()).json();
    expect(next.logSourceProbe.action).toBe("discover");
    expect(next.logCollections).toEqual([]);
    db.agentNode.findUnique.mockResolvedValue({...agent,logDiscovery:{at:Date.now(),services:[],candidates:[],changes:[]}});
    expect((await (await pulse()).json()).logSourceProbe).toBeUndefined();
  });

  it("requires fresh verification and isolates source removal",async()=>{
    const source={path:"/a.log",startAtEnd:true};
    const second={path:"/b.log",startAtEnd:true};
    const agent={id:"agent-1",status:"active",mode:"logs",statsJson:{smartLogs:true},logCollection:source};
    db.agentNode.findUnique.mockResolvedValue(agent);
    db.agentNode.updateMany.mockResolvedValue({count:1});
    const patch=(params:object)=>PATCH(adminRequest(base+"/log-sources",{agentId:"agent-1",...params}));
    const probe={requestId,source:second,result:{id:requestId,action:"verify",verification:{status:"verified",sampledLines:1,matchedLines:1}}};
    db.agentLogSourceProbe.findUnique.mockResolvedValue({...probe,expiresAt:new Date(0)});
    expect((await patch({action:"add",requestId})).status).toBe(409);
    db.agentLogSourceProbe.findUnique.mockResolvedValue({...probe,expiresAt:new Date(Date.now()+60000)});
    expect((await patch({action:"add",requestId})).status).toBe(200);
    expect(db.agentNode.updateMany.mock.lastCall?.[0].data.logCollection).toEqual([source,second]);
    db.agentNode.findUnique.mockResolvedValue({...agent,logCollection:[source,second]});
    expect((await patch({action:"remove",path:source.path})).status).toBe(200);
    expect(db.agentNode.updateMany.mock.lastCall?.[0].data.logCollection).toEqual(second);
  });
});
