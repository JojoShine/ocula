import {randomUUID} from "node:crypto";
import {expect,it} from "vitest";
import {createSessionToken,getAdminCredentials,SESSION_COOKIE_NAME} from "@/lib/auth";
import {ingestEvents} from "@/lib/ingest";
import {ingestLogBatch} from "@/lib/ingest-log-batch";
import {IngestEventSchema} from "@/lib/protocol";
import prisma from "@/lib/prisma";
import {GET} from "./route";

it.runIf(process.env.OCULA_TEST_UNIFIED==="1")("follows per-request evidence without treating concurrent TCP traffic as forwarding",async()=>{
  const db=new URL(process.env.DATABASE_URL!);
  expect(db.hostname).toBe("127.0.0.1");
  expect(db.pathname).toBe("/unified");
  const base="http://localhost/api/v1/request-path?";
  const cookie=SESSION_COOKIE_NAME+"="+createSessionToken(getAdminCredentials().username);
  const get=(q:string)=>GET(new Request(base+q,{headers:{cookie}}));
  expect((await GET(new Request(base+"visit=bad"))).status).toBe(401);
  expect((await get("visit=a&signal=b")).status).toBe(400);
  const host=randomUUID()+".test",path="/api/items",now=new Date(Date.now()-2000);
  const make=(interfaceIp:string)=>prisma.agentNode.create({data:{name:interfaceIp,mode:"unified",tokenHash:randomUUID(),tokenPrefix:"test",statsJson:{host:{interfaceIp}}}});
  const gateway="10.1.1.141",ip="10.1.1.11",port=8090;
  const {id:agentId}=await make(gateway),backend=await make(ip);
  const event={host,occurredAt:now.toISOString(),normalizedPath:path,rawPath:path,method:"GET",statusCode:502,responseBytes:321,authType:"none"};
  const requestKey="a".repeat(64),attempt={ip,port,status:502,durationMs:14};
  const log=(key:string,sequence:number)=>ingestLogBatch(agentId,{streamId:"a".repeat(32),sequence},[
    IngestEventSchema.parse({...event,requestPath:{requestKey:key,attempts:[attempt]}})],true);
  const wire=(id:string,peerIp:string,target:string,key:string)=>ingestEvents([IngestEventSchema.parse({...event,
    sourceIp:peerIp,quality:{family:"absent",peerIp},trafficFingerprint:randomUUID().replaceAll("-",""),
    requestPath:{requestKey:key,target:{ip:target,port:target===gateway?80:port}}})],
    {agentId:id,unifiedSource:"network",sniffTraffic:true});
  await wire(agentId,"192.0.2.21",gateway,requestKey);
  await log("b".repeat(64),1);
  expect(await prisma.apiVisit.count({where:{agentId}})).toBe(2);
  await log(requestKey,2);
  await wire(backend.id,gateway,ip,requestKey);
  await wire(backend.id,"192.0.2.22",ip,requestKey);
  const visit=await prisma.apiVisit.findFirstOrThrow({where:{agentId,observedBy:{has:"network"}}});
  const res=await get("visit="+visit.id);
  expect(res.headers.get("cache-control")).toContain("no-store");
  const detail=await res.json();
  expect(detail).toMatchObject({joined:true,candidates:[],source:"192.0.2.21"});
  expect(detail.observations).toContainEqual(expect.objectContaining({source:"log",attempts:[attempt]}));
  expect(detail.related).toHaveLength(1);
  expect(JSON.stringify(detail)).not.toContain(requestKey);
  await prisma.egressSample.create({data:{agentId,remote:ip,port,protocol:"TCP",subject:"TCP / "+ip+" / "+port,
    at:now,first:now,since:now,batchId:randomUUID(),localPort:36000,groups:1,tx:100,rx:200}});
  const query="agent="+agentId+"&days=1&ip="+ip+"&port="+port;
  expect((await (await get(query)).json()).total).toBe(2);
  const incident=await prisma.incident.create({data:{businessId:host,businessName:host,owner:"",importance:"一般",openedAt:now,lastSeenAt:now,
    signals:{create:{kind:"traffic",sourceId:host,fingerprint:host,title:"5xx",detail:"",severity:"high",endpoints:["GET "+host+path],
      observedAt:now,openedAt:now,lastSeenAt:now}}},include:{signals:true}});
  expect((await (await get("signal="+incident.signals[0].id)).json()).total).toBe(4);
  await prisma.visitHop.deleteMany({where:{visitId:visit.id}});
  expect((await (await get("visit="+visit.id)).json()).candidates).toHaveLength(1);
  expect((await (await get(query)).json()).rows.map((r:{basis:string})=>r.basis)).toEqual(["目标地址匹配","同期通信 · 未确认"]);
  const assetId=(await prisma.asset.findFirstOrThrow({where:{host}})).id;
  for(const delay of [0,10])await prisma.attackObservation.create({data:{id:randomUUID(),assetId,ruleCode:"test"+delay,method:"GET",normalizedPath:path,observedPort:80,
    sourceKind:"agent",occurredAt:new Date(+now+delay),httpStatus:502,outcome:"unknown",reason:"",coverage:"",trace:{agentId,visitId:visit.id,targetIp:ip,targetPort:port}}});
  expect(await (await get("visit="+visit.id)).json()).toMatchObject({candidates:[],observations:[{source:"archive",target:{ip,port}}]});
  const rule=await prisma.riskRule.create({data:{code:host,name:"test",description:"",category:"test",severity:"high",remediation:""}});
  const fact=await prisma.riskFact.create({data:{assetId,endpointId:visit.endpointId,ruleId:rule.id,title:"test",severity:"high",
    evidences:{create:[0,1].map(()=>({visitId:visit.id,occurredAt:now,httpStatus:502,authType:"none"}))}}});
  const risk=await prisma.incidentSignal.create({data:{incidentId:incident.id,kind:"risk",sourceId:fact.id,fingerprint:fact.id,title:"risk",
    detail:"",severity:"high",endpoints:[],observedAt:now,openedAt:now,lastSeenAt:now}});
  expect((await (await get("signal="+risk.id)).json()).total).toBe(1);
  expect(await (await get(query)).json()).toMatchObject({total:2,rows:[{basis:"目标地址匹配"},{basis:"目标地址匹配"}]});
  for(let i=0;i<9;i++)await wire(agentId,"192.0.2.23",gateway,"e".repeat(64));
  const page=await (await get(query+"&page=2")).json();
  expect(page.total).toBe(11);
  expect(page.rows).toHaveLength(1);
  expect(page.rows[0].basis).toBe("同期通信 · 未确认");
});
