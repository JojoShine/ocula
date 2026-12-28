import { randomUUID } from "node:crypto";
import { expect, it, vi } from "vitest";
import { createSessionToken, getAdminCredentials, SESSION_COOKIE_NAME } from "@/lib/auth";
import prisma from "@/lib/prisma";
import { rootCertificates } from "node:tls";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { GET, DELETE, POST } from "./route";
import { POST as exchange } from "./exchange/route";
import { POST as pulse } from "../heartbeat/route";
import { POST as legacy } from "../route";

it.runIf(process.env.OCULA_TEST_UNIFIED === "1")("redeems once, rejects stale codes and leaves Token registrations working", async () => {
  const db = new URL(process.env.DATABASE_URL!);
  expect([db.hostname, db.pathname]).toEqual(["127.0.0.1", "/unified"]);
  vi.stubEnv("OCULA_AGENT_SERVER", "https://example.test/ocula");
  vi.stubEnv("NEXT_PUBLIC_OCULA_BASE_PATH", "/ocula");
  vi.stubEnv("OCULA_AGENT_CA_FILE", "");
  const url = "https://example.test/ocula/api/v1/agents/enrollment";
  const cookie = SESSION_COOKIE_NAME + "=" + createSessionToken(getAdminCredentials().username);
  function post(data: object, headers: Record<string, string> = {}) {
    return new Request(url, {method: "POST",headers: {"Content-Type": "application/json",...headers},body: JSON.stringify(data)});
  }
  const name = randomUUID();
  const args = {name,platform:"windows",mode:"unified"};
  const issue = async () => {
    const res = await POST(post(args,{cookie}));
    expect(res.status).toBe(201);
    expect(res.headers.get("Cache-Control")).toContain("no-store");
    return res.json() as Promise<{code:string;digest:string}>;
  };
  const redeem = (code:string,platform="windows")=>exchange(post({code,mode:"unified",platform}));
  try {
    expect((await POST(post(args))).status).toBe(401);
    expect((await POST(post(args,{cookie,"X-Forwarded-Proto":"http"}))).status).toBe(400);
    expect((await exchange(post({code:"x".repeat(35000)}))).status).toBe(413);
    const first = await issue();
    expect((await exchange(post({...args,code:first.code},{"X-Forwarded-Proto":"http"}))).status).toBe(400);
    const payload=JSON.parse(Buffer.from(first.code.slice("ocula_join_".length),"base64url").toString());
    expect(payload.server).toBe("https://example.test/ocula");
    expect(payload.expires-Date.now()).toBeGreaterThan(890000);
    expect((await redeem(first.code,"linux")).status).toBe(401);
    const results = await Promise.all([redeem(first.code),redeem(first.code)]);
    expect(results.map(r=>r.status).sort()).toEqual([200,401]);
    expect(await prisma.agentNode.count({where:{name}})).toBe(1);
    const {token} = await results.find(r=>r.ok)!.json();
    const old = await (await legacy(post({name,mode:"unified"},{cookie}))).json();
    for(const t of [token,old.token]){
      const res=await pulse(post({mode:"unified",stats:{platform:"windows"}},{Authorization:"Bearer "+t}));
      expect(res.ok).toBe(true);
      expect(await res.json()).toHaveProperty("policy.host",true);
    }
    const dir = await mkdtemp(join(tmpdir(), "ocula-enroll-"));
    try {
      const ca = join(dir, "bundle.pem");
      vi.stubEnv("OCULA_AGENT_CA_FILE", ca);
      const settings = () => GET(new Request(url, { headers: { cookie } }));
      expect((await settings()).status).toBe(503);
      await writeFile(ca, rootCertificates[0] + "\n" + rootCertificates[1]);
      const { fingerprint, profile } = await (await settings()).json();
      expect(profile).toMatch(/^ocula_ca_/);
      expect(fingerprint).toMatch(/^[a-f0-9]{64}$/);
      const heartbeat = async (digest?: string) => {
        const headers: Record<string, string> = {Authorization: "Bearer " + token};
        if (digest) headers["X-Ocula-Trust"] = digest;
        return (await pulse(post({mode: "unified", stats: {platform: "windows"}}, headers))).json();
      };
      expect(await heartbeat()).not.toHaveProperty("agentTrust");
      expect(await heartbeat("a".repeat(64))).toHaveProperty("agentTrust.sha256", fingerprint);
      const before = await (await settings()).json();
      expect(before.total).toBeGreaterThan(before.current);
      expect(await heartbeat(fingerprint)).not.toHaveProperty("agentTrust");
      expect((await (await settings()).json()).current).toBe(before.current + 1);
      await writeFile(ca, rootCertificates[0] + "\n-----BEGIN PRIVATE KEY-----");
      expect((await settings()).status).toBe(503);
      expect(await heartbeat(fingerprint)).toMatchObject({ok: true});
    } finally {
      vi.stubEnv("OCULA_AGENT_CA_FILE", "");
      await rm(dir, {recursive: true});
    }
    const expired=await issue();
    await prisma.agentEnrollment.update({where:{digest:expired.digest},data:{expiresAt:new Date(0)}});
    expect((await redeem(expired.code)).status).toBe(401);
    const revoked=await issue();
    expect((await DELETE(new Request(url+"?digest="+revoked.digest,{method:"DELETE",headers:{cookie}}))).ok).toBe(true);
    expect((await redeem(revoked.code)).status).toBe(401);
  } finally {
    vi.unstubAllEnvs();
    await prisma.agentNode.deleteMany({where:{name}});
    await prisma.agentEnrollment.deleteMany({where:{name}});
  }
});
