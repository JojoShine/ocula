import { randomUUID } from "node:crypto";
import { expect, it } from "vitest";
import { createSessionToken, getAdminCredentials, SESSION_COOKIE_NAME } from "@/lib/auth";
import { desiredPolicy } from "@/lib/agent-policy";
import prisma from "@/lib/prisma";
import { POST as create } from "./route";
import { PATCH as configure } from "./[id]/route";
import { POST as probe, PATCH as confirm } from "./log-sources/route";
import { POST as heartbeat } from "./heartbeat/route";
import { POST as ingest } from "../ingest/batch/route";
import { GET as network } from "../network/route";

// Only run against a disposable, migrated local database.
it.runIf(process.env.OCULA_TEST_UNIFIED==="1")("merges observations in either order and respects the registered modules",async()=>{
  const db=new URL(process.env.DATABASE_URL!);
  expect(db.hostname).toBe("127.0.0.1");
  expect(db.pathname).toBe("/unified");
  const base="http://localhost/api/v1/";
  const cookie=SESSION_COOKIE_NAME+"="+createSessionToken(getAdminCredentials().username);
  const req=(path:string,data:object,token?:string)=>new Request(base+path,{
    method:"POST",headers:{"content-type":"application/json",...(token?{authorization:"Bearer "+token}:{cookie})},
    body:JSON.stringify(data),
  });
  const host=randomUUID()+".example.test";
  const mode="unified";
  const created=await create(req("agents",{name:host,mode}));
  expect(created.status).toBe(201);
  const {agent,token}=await created.json();
  const agentId:string=agent.id;
  const policy=desiredPolicy(null);
  const pulse=(type=mode)=>heartbeat(req("agents/heartbeat",{mode:type,version:"0.4.0",
    stats:{logSources:true,smartLogs:true,host:{interface:"eth0",disk:"",values:{rxBps:120,txBps:140}}}},token));
  const patch=(data:object)=>configure(new Request(req("agents/"+agentId,data),{method:"PATCH"}),{params:Promise.resolve({id:agentId})});
  expect((await pulse("sniff")).status).toBe(403);
  const first=await (await pulse()).json();
  expect(first).toMatchObject({policy,logSourceProbe:{action:"discover"},logCollections:[]});
  const second=Math.floor(Date.now()/1000)*1000-3000;
  const event=(path:string,ms=0)=>({occurredAt:new Date(second+ms).toISOString(),host,method:"GET",
    normalizedPath:path,rawPath:path,statusCode:200,responseBytes:321,authType:"none"});
  const batch=(events:object[],stream?:string)=>ingest(req("ingest/batch",{
    mode,events,...(stream?{logBatch:{streamId:stream.repeat(32),sequence:1}}:{}),
  },token));
  const path="/api/test", other="/api/other";
  const live={...event(path,55),trafficFingerprint:"1".repeat(32),sourceIp:"192.0.2.6"};
  expect((await batch([live])).status).toBe(409);
  expect((await patch({network:true})).status).toBe(400);
  expect((await patch({...policy,network:true,discovery:false})).status).toBe(200);
  const next=await (await pulse()).json();
  expect(next.policy.network).toBe(true);
  expect(next.logSourceProbe).toBeUndefined();
  const logs=()=>batch([event(path),event(path)],"a");
  expect((await logs()).status).toBe(409);
  const file="/var/log/test-access.log";
  const job=await probe(req("agents/log-sources",{agentId,action:"verify",path:file}));
  const {requestId}=await job.json();
  expect(job.status).toBe(202);
  const verified=await heartbeat(req("agents/heartbeat",{mode,stats:{smartLogs:true,logSources:true},
    logSourceResult:{id:requestId,action:"verify",verification:{status:"verified",format:"combined",sampledLines:2,matchedLines:2}}},token));
  expect(verified.status).toBe(200);
  expect((await confirm(new Request(req("agents/log-sources",{agentId,action:"add",requestId}),{method:"PATCH"}))).status).toBe(200);
  expect((await (await pulse()).json()).logCollections[0].path).toBe(file);
  expect((await logs()).status).toBe(200);
  expect((await (await logs()).json()).summary).toBeUndefined();
  expect((await batch([live,{...event(other,100),trafficFingerprint:"2".repeat(32)}])).status).toBe(200);
  expect((await batch([event(other)],"b")).status).toBe(200);
  expect((await batch([live])).status).toBe(200);
  const visits=await prisma.apiVisit.findMany({where:{agentId}});
  expect(visits).toHaveLength(3);
  expect(visits.filter(v=>v.observedBy.length===2)).toHaveLength(2);
  expect(visits.filter(v=>v.ip==="192.0.2.6")).toHaveLength(1);
  const endpoints=await prisma.apiEndpoint.findMany({where:{asset:{host}}});
  expect(endpoints.find(e=>e.normalizedPath===path)).toMatchObject({hitCount:2,statusCodesJson:{"200":2}});
  expect(endpoints.find(e=>e.normalizedPath===other)?.hitCount).toBe(1);
  const report=await network(new Request(base+"network?agentId="+agentId,{headers:{cookie}}));
  const data=await report.json();
  expect(data.top[0]).toMatchObject({host,requests:3,bytes:963});
  expect(data.latest).toMatchObject({rxBps:960,txBps:1120});
  const concurrent=await Promise.all([
    batch([event("/api/race")],"c"),
    batch([{...event("/api/race",80),trafficFingerprint:"3".repeat(32)}]),
  ]);
  expect(concurrent.map(r=>r.status)).toEqual([200,200]);
  expect(await prisma.apiVisit.count({where:{agentId}})).toBe(4);
  expect((await patch({...policy,logs:false})).status).toBe(200);
  expect((await batch([event(path)],"d")).status).toBe(409);
  expect((await (await pulse()).json()).logCollections).toEqual([]);
  expect((await patch(policy)).status).toBe(200);
  expect((await (await pulse()).json()).logCollections[0].path).toBe(file);
  expect((await prisma.agentNode.findUniqueOrThrow({where:{id:agentId}})).mode).toBe(mode);

  // A dedicated log can have a fixed authority but no byte field, while a
  // general log on the same machine falls back to its IP when Host is absent.
  const ip="192.0.2.77";
  expect((await patch({...policy,network:true})).status).toBe(200);
  await prisma.agentNode.update({where:{id:agentId},data:{
    logCollection:[{path:file,host:host+":81"},{path:"/var/log/general.log",host:ip}],
    statsJson:{modules:{ports:"81",iface:"eth0",networkState:"running",captured:0,applied:{...policy,network:true}}},
  }});
  const log=(p:string)=>({...event(p),host:host+":81",responseBytes:0});
  const general=(p:string)=>({...event(p),host:ip});
  const wire=(p:string,ms=42)=>({...event(p,ms),trafficFingerprint:randomUUID().replaceAll("-","")});
  const logFirst="/api/log-first",later="/api/later",fallback="/api/fallback",alias="/api/alias";
  expect((await batch([log(logFirst),log(logFirst)],"e")).status).toBe(200);
  expect((await batch([general(fallback)],"f")).status).toBe(200);
  const packet=wire(logFirst);
  expect((await batch([packet,wire(logFirst,43),wire(later),wire(fallback),wire(alias)])).status).toBe(200);
  expect((await batch([packet])).status).toBe(200);
  expect((await batch([log(later)],"1")).status).toBe(200);
  expect((await batch([general(alias)],"2")).status).toBe(200);
  const paired=await prisma.apiVisit.findMany({where:{agentId,endpoint:{normalizedPath:{in:[logFirst,later,fallback,alias]}}},include:{endpoint:{include:{asset:true}}}});
  expect(paired).toHaveLength(5);
  for(const row of paired){
    expect(row.observedBy).toHaveLength(2);
    expect(row.observedBy).toContain("network");
    expect(row.bytes).toBe(321);
    const hits=row.endpoint.normalizedPath===logFirst?2:1;
    expect(row.endpoint).toMatchObject({asset:{host},observedPort:81,hitCount:hits,avgResponseBytes:321,statusCodesJson:{"200":hits}});
  }
  const distinct="/api/separate";
  expect((await batch([wire(distinct)])).status).toBe(200);
  expect((await batch([{...log(distinct),responseBytes:50}, {...log(distinct),host:host+":82"},
    {...log(distinct),host:"other.example.test:81"},{...log(distinct),statusCode:404},
    {...log(distinct),occurredAt:new Date(second+1000).toISOString()}],"3")).status).toBe(200);
  expect(await prisma.apiVisit.count({where:{agentId,endpoint:{normalizedPath:distinct}}})).toBe(6);

  const race="/api/alias-race";
  const both=await Promise.all([batch([general(race)],"4"),batch([wire(race)])]);
  expect(both.map(r=>r.status)).toEqual([200,200]);
  expect(await prisma.apiVisit.count({where:{agentId,endpoint:{normalizedPath:race}}})).toBe(1);
  const ambiguous="/api/ambiguous";
  await batch([wire(ambiguous),{...wire(ambiguous,77),host:"192.0.2.88"}]);
  await batch([general(ambiguous)],"5");
  expect(await prisma.apiVisit.count({where:{agentId,endpoint:{normalizedPath:ambiguous}}})).toBe(3);

  await prisma.agentNode.update({where:{id:agentId},data:{
    statsJson:{modules:{ports:"81,82",iface:"eth0",networkState:"running",captured:0,applied:{...policy,network:true}}},
  }});
  const multi="/api/multi";
  await batch([wire(multi)]);
  await batch([log(multi)],"6");
  expect(await prisma.apiVisit.count({where:{agentId,endpoint:{normalizedPath:multi}}})).toBe(2);
},20000);
