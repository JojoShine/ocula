import { randomUUID } from "node:crypto";
import { expect, it } from "vitest";
import { createSessionToken, getAdminCredentials, SESSION_COOKIE_NAME } from "@/lib/auth";
import { desiredPolicy } from "@/lib/agent-policy";
import prisma from "@/lib/prisma";
import {packetCoverage} from "@/lib/packet-coverage";
import { GET as agents, POST as create } from "./route";
import { PATCH as configure } from "./[id]/route";
import { POST as probe, PATCH as confirm } from "./log-sources/route";
import { PATCH as sessions } from "./[id]/sessions/route";
import { GET as windows } from "../network/sessions/route";
import { GET as reads } from "../behavior/reads/route";
import { POST as heartbeat } from "./heartbeat/route";
import { POST as ingest } from "../ingest/batch/route";
import { GET as network } from "../network/route";
import { GET as sensitive } from "../businesses/sensitive/route";

it.runIf(process.env.OCULA_TEST_UNIFIED==="1")("counts abnormal JWT returns but not issued demo sessions on the same route",async()=>{
  const db=new URL(process.env.DATABASE_URL!);
  expect([db.hostname,db.pathname]).toEqual(["127.0.0.1","/unified"]);
  const cookie=SESSION_COOKIE_NAME+"="+createSessionToken(getAdminCredentials().username);
  const post=(data:object,token?:string)=>new Request("http://localhost/api/v1/",{
    method:"POST",headers:{"content-type":"application/json",...(token?{authorization:"Bearer "+token}:{cookie})},
    body:JSON.stringify(data),
  });
  const host=randomUUID()+".example.test",mode="unified",path="/api/auth/demo-token";
  const {agent,token}=await (await create(post({mode,name:host}))).json();
  await prisma.agentNode.update({where:{id:agent.id},data:{collectionPolicy:{...desiredPolicy(null),network:true}}});
  const send=(matchedCount:number)=>ingest(post({mode,events:[{host,method:"POST",statusCode:200,authType:"none",
    occurredAt:new Date().toISOString(),rawPath:path,normalizedPath:path,trafficFingerprint:randomUUID().replaceAll("-",""),
    responseKeys:["$.data.accessToken","$.data.tokenType","$.data.expiresIn"],
    findings:[{direction:"response_body",jsonPath:"$.data.accessToken",dataType:"jwt",level:"L4",matchedCount}],
  }]},token));
  const visits=()=>prisma.apiVisit.findMany({where:{agentId:agent.id},select:{sensitive:true},orderBy:{sensitive:"asc"}});
  const facts=()=>prisma.riskFact.findMany({where:{asset:{host}},select:{rule:{select:{code:true}}}});
  expect((await send(1)).status).toBe(200);
  expect(await visits()).toEqual([{sensitive:0}]);
  expect(await facts()).toEqual([]);
  expect((await send(2)).status).toBe(200);
  expect(await visits()).toEqual([{sensitive:0},{sensitive:2}]);
  expect(await facts()).toContainEqual({rule:{code:"SECRET_KEY_RESPONSE_LEAK"}});
  const at=Date.now();
  const url="http://localhost/api/v1/businesses/sensitive?at="+at;
  const detail=(q="")=>sensitive(new Request(url+q,{headers:{cookie}}));
  expect((await sensitive(new Request(url))).status).toBe(401);
  expect((await detail("&auth=invalid")).status).toBe(400);
  const business=await prisma.businessSystem.create({data:{name:host,owner:"",unit:"",environment:"测试",importance:"一般",rules:[{host,path:"/api/auth"}]}});
  const report=await detail("&auth=missing");
  expect(report.headers.get("cache-control")).toContain("no-store");
  const result=await report.json();
  const visit=result.rows.find((v:{endpoint:{business:string}})=>v.endpoint.business===business.name);
  expect(visit).toMatchObject({anonymous:true,sensitiveTypes:["jwt"],packet:null,endpoint:{normalizedPath:path}});
  expect(visit.risks.length).toBeGreaterThan(0);
  expect(visit).not.toHaveProperty("hashes");
  expect(visit).not.toHaveProperty("ip");
  expect((await (await detail("&auth=seen")).text())).not.toContain(host);
  await prisma.businessSystem.delete({where:{id:business.id}});
  expect(await (await detail()).text()).not.toContain(host);
});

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
  expect(data.flows).toMatchObject({enabled:false,flowDNS:false,flowProcess:false,windows:0});
  expect(data.top[0]).toMatchObject({host,requests:3,bytes:963});
  expect(data.latest).toMatchObject({rxBps:960,txBps:1120});
  const concurrent=await Promise.all([
    batch([event("/api/race")],"c"),
    batch([{...event("/api/race",80),trafficFingerprint:"3".repeat(32)}]),
  ]);
  expect(concurrent.map(r=>r.status)).toEqual([200,200]);
  expect(await prisma.apiVisit.count({where:{agentId}})).toBe(4);
  const probePath="/.env",peerIp="8.8.8.8";
  const fromLog={...event(probePath),quality:{peerIp,family:"absent",forwarded:["1.1.1.1"]}};
  expect((await batch([fromLog],"7")).status).toBe(200);
  const probes=()=>prisma.apiVisit.findMany({where:{agentId,endpoint:{normalizedPath:probePath}}});
  expect(await probes()).toMatchObject([{ip:peerIp,sourceBasis:"peer"}]);
  expect((await batch([{...event(probePath,2),quality:{peerIp:"1.1.1.1",family:"absent"},trafficFingerprint:"4".repeat(32)}])).status).toBe(200);
  expect(await probes()).toHaveLength(2);
  expect((await batch([{...event(probePath,3),trafficFingerprint:"5".repeat(32)}])).status).toBe(200);
  expect(await probes()).toHaveLength(2);
  expect(await probes()).toContainEqual(expect.objectContaining({ip:peerIp,sourceBasis:"peer"}));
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

  const domain=await prisma.asset.findUniqueOrThrow({where:{host}});
  const fallbackAsset=await prisma.asset.findUniqueOrThrow({where:{host:ip}});
  expect((await packetCoverage(fallbackAsset.id,false,"related")).ids).toEqual([]);
  await prisma.$executeRaw`INSERT INTO "ApiRouteMap" ("assetId",entries,nodes,"includeUnknown",revision)
    VALUES (${domain.id},ARRAY['https:443'],${JSON.stringify([{agentId,port:81}])}::jsonb,true,'test')`;
  const related=await packetCoverage(fallbackAsset.id,false,"related");
  expect(related.ids).toHaveLength(1);
  expect(related.states.get(related.ids![0])).toMatchObject({status:"logs",related:{host}});
  expect(related.counts.ready).toBe(0);
  await prisma.agentNode.update({where:{id:agentId},data:{
    statsJson:{modules:{ports:"81,82",iface:"eth0",networkState:"running",captured:0,applied:{...policy,network:true}}},
  }});
  expect((await packetCoverage(fallbackAsset.id,false,"related")).ids).toEqual([]);
  await prisma.$executeRaw`DELETE FROM "ApiRouteMap" WHERE "assetId"=${domain.id}`;
  const multi="/api/multi";
  await batch([wire(multi)]);
  await batch([log(multi)],"6");
  expect(await prisma.apiVisit.count({where:{agentId,endpoint:{normalizedPath:multi}}})).toBe(2);

  const control=(enabled:boolean)=>sessions(new Request(req("agents/"+agentId+"/sessions",{enabled}),{method:"PATCH"}),{params:Promise.resolve({id:agentId})});
  const enableAll=()=>sessions(new Request(req("agents/"+agentId+"/sessions",{enabled:true,dns:true,process:true}),{method:"PATCH"}),{params:Promise.resolve({id:agentId})});
  const beat=async (flows?:object)=> (await heartbeat(req("agents/heartbeat",{
    mode,version:"0.5.0",stats:{flowActive:!!flows},flows},token))).json();
  expect((await control(true)).status).toBe(409);
  expect((await beat()).flowEpoch).toBeUndefined();
  expect((await enableAll()).status).toBe(409);
  expect((await control(true)).status).toBe(200);
  const flowSummary=async()=> (await (await network(new Request(base+"network?agentId="+agentId,{headers:{cookie}}))).json()).flows;
  expect(await flowSummary()).toMatchObject({enabled:true,flowDNS:false,flowProcess:false,windows:0});
  const epoch=(await beat()).flowEpoch;
  expect(epoch).toBeTruthy();
  const end=Date.now()-100;
  const flow={epoch,id:"f".repeat(32),start:end-60000,end,tx:100,rx:50,skipped:0,omitted:0,
    rows:[{local:"10.0.0.1",remote:"192.0.2.6",localPort:80,remotePort:4999,tx:100,rx:50,protocol:"TCP"}]};
  expect((await beat(flow)).flowAck).toBe(flow.id);
  expect((await beat(flow)).flowAck).toBe(flow.id);
  const summary=await (await network(new Request(base+"network?agentId="+agentId,{headers:{cookie}}))).json();
  expect(summary.flows).toMatchObject({tx:100,windows:1});
  const url=base+"network/sessions?agentId="+agentId+"&hours=1&index=0&end="+Date.now();
  expect((await windows(new Request(url))).status).toBe(401);
  expect((await (await windows(new Request(url,{headers:{cookie}}))).json()).window.rows).toEqual(flow.rows);
  const annotated=await (await windows(new Request(url+"&annotate=1",{headers:{cookie}}))).json();
  expect(annotated.window.rows[0]).toMatchObject({...flow.rows[0],session:flow.id+":0",internal:false});
  const stale={...flow,id:"a".repeat(32),start:end-750000,end:end-690000};
  const rejected=await beat(stale);
  expect(rejected.flowAck).toBeUndefined();
  expect(rejected.flowReject).toBe(stale.id);
  expect((await beat(stale)).flowReject).toBe(stale.id);
  expect(await prisma.auditLog.count({where:{action:"agent.sessions.reject",targetId:agentId}})).toBe(1);
  const watch=async()=> (await prisma.agentNode.findUniqueOrThrow({where:{id:agentId}})).statsJson;
  expect(await watch()).toMatchObject({flowWatch:{error:"expired",last:end}});
  const wrong=await beat({...flow,epoch:randomUUID()});
  expect(wrong.flowReject).toBeUndefined();
  expect(wrong.flowAck).toBeUndefined();
  const mixed={...flow,id:"b".repeat(32),end:end+50,rows:[{...flow.rows[0],direction:"out",first:end-500,since:end-100,last:end}]};
  expect((await beat(mixed)).flowAck).toBe(mixed.id);
  expect(await watch()).toMatchObject({flowWatch:{last:end+50}});
  expect(await watch()).not.toHaveProperty("flowWatch.error");
  expect(await prisma.egressSample.count({where:{agentId,batchId:mixed.id}})).toBe(0);
  expect(await prisma.flowWindow.count({where:{agentId}})).toBe(2);
  expect((await control(false)).status).toBe(200);
  expect(await flowSummary()).toMatchObject({enabled:false,windows:2});
  expect((await beat({...flow,id:"e".repeat(32)})).flowAck).toBeUndefined();
  expect(await prisma.flowWindow.count({where:{agentId}})).toBe(2);
  expect((await beat()).policy.network).toBe(true);
  const downloads=[1,2,3,4].map(i=>({...event("/api/export",100*i),trafficFingerprint:String(i+4).repeat(32),
    authType:"bearer",actorHash:"act_"+"b".repeat(20),responseBytes:18*1048576,responseContentType:"text/csv"}));
  expect((await batch(downloads)).ok).toBe(true);
  const signals=(await (await reads(new Request(base+"behavior/reads",{headers:{cookie}}))).json()).rows;
  expect(signals.filter((r:{host:string;code:string})=>r.host===host && r.code==="BEHAVIOR_DOWNLOAD")).toHaveLength(1);
  await heartbeat(req("agents/heartbeat",{mode,version:"0.5.1",stats:{flowActive:false}},token));
  expect((await enableAll()).status).toBe(200);
  expect(await flowSummary()).toMatchObject({enabled:true,flowDNS:true,flowProcess:true,windows:2});
  expect((await control(false)).status).toBe(200);
  expect(await flowSummary()).toMatchObject({enabled:false,flowDNS:false,flowProcess:false,windows:2});
  await create(req("agents",{name:host,mode}));
  const focused=await agents(new Request(base+"agents?view=nodes&pageSize=1&focus="+agentId,{headers:{cookie}}));
  expect((await focused.json()).agents[0].id).toBe(agentId);
},20000);
