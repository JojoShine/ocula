import {randomUUID} from "node:crypto";
import {it,expect,vi} from "vitest";
import {SESSION_COOKIE_NAME,createSessionToken,getAdminCredentials} from "@/lib/auth";
import prisma from "@/lib/prisma";
import {GET} from "./route";

it.runIf(process.env.OCULA_TEST_UNIFIED==="1")("separates unresolved local hops without losing real clients, internal traffic or impacts",async()=>{
  const db=new URL(process.env.DATABASE_URL!);
  expect([db.hostname,db.pathname]).toEqual(["127.0.0.1","/unified"]);
  const host=randomUUID()+".test",agentId=randomUUID();
  const asset=await prisma.asset.create({data:{host}});
  const cookie=SESSION_COOKIE_NAME+"="+createSessionToken(getAdminCredentials().username);
  const read=async(q="")=>(await GET(new Request("http://localhost/?host="+host+q,{headers:{cookie}}))).json();
  vi.stubEnv("OCULA_TRUSTED_PROXY_HOPS",agentId+"@172.22.0.1");
  vi.stubEnv("OCULA_LOCAL_HOPS",agentId+"@172.17.0.1");
  try{
    const row=(sourceIp:string,outcome="attempt",peerIp=sourceIp)=>({
      id:randomUUID(),assetId:asset.id,sourceIp,sourceKey:sourceIp,method:"GET",normalizedPath:"/shop",observedPort:80,
      sourceKind:"agent",sourceBasis:peerIp===sourceIp?"peer":"proxy",trace:{peerIp,agentId},occurredAt:new Date(Date.now()-1000),
      ruleCode:"SQLI_ATTACK_DETECTED",httpStatus:200,outcome,reason:"test",coverage:"unknown"});
    await prisma.attackObservation.createMany({data:[
      row("127.0.0.1"),row("::1"),row("::ffff:7f00:1"),row("172.22.0.1"),row("172.17.0.1"),row("172.22.0.22"),
      row("127.0.0.1","impact"),row("192.0.2.4","blocked","127.0.0.1")
    ]});
    expect((await read()).total).toBe(3);
    expect((await read("&origin=local&view=targets")).items[0]).toMatchObject({requests:6,impacts:1});
    expect((await read("&origin=all&view=sources")).total).toBe(7);
    expect((await read("&view=trend")).items[0].requests).toBe(3);
    const impact=(await read("&outcome=impact")).items[0];
    const key=new URLSearchParams({assetId:asset.id,bucket:impact.bucket,ruleCode:impact.ruleCode,observedPort:"80",
      sourceKey:impact.sourceKey,sourceIp:impact.sourceIp});
    expect((await read("&"+key)).items).toMatchObject([{outcome:"impact"}]);
  }finally{
    vi.unstubAllEnvs();
    await prisma.asset.delete({where:{id:asset.id}});
  }
});
