import {randomUUID} from "node:crypto";
import {it,expect,vi} from "vitest";
import {createSessionToken,getAdminCredentials,SESSION_COOKIE_NAME} from "@/lib/auth";
import {ipLocation} from "@/lib/ip-location";
import {saveDistribution,readCapture} from "@/lib/log-archive";
import {syncIncidents} from "@/lib/incident-scheduler";
import {GET as workbench} from "../workbench/route";
import prisma from "@/lib/prisma";
import type {Review} from "@/lib/review";
import {GET,POST} from "./route";

it.runIf(process.env.OCULA_TEST_UNIFIED==="1")("reviews a shared host once, keeps recovered evidence and escalates only with corroboration",async()=>{
  const url=new URL(process.env.DATABASE_URL!);
  expect([url.hostname,url.pathname]).toEqual(["127.0.0.1","/unified"]);
  const now=new Date(),key=randomUUID(),admin=getAdminCredentials().username;
  vi.stubEnv("OCULA_REVIEW_FROM",new Date(+now-1000).toISOString());
  vi.stubEnv("SMTP_HOST","smtp.example.test");
  vi.stubEnv("SMTP_FROM_EMAIL","noreply@example.test");
  vi.stubEnv("OCULA_ADMIN_EMAIL","admin@example.test");
  const base="http://localhost/api/v1/review";
  const headers={cookie:SESSION_COOKIE_NAME+"="+createSessionToken(admin),"content-type":"application/json"};
  const request=()=>new Request(base,{headers});
  const total=async()=>(await (await workbench(request())).json()).pendingTotal;
  const before=await total();
  const node=await prisma.agentNode.create({data:{name:key,tokenHash:key,tokenPrefix:"test",mode:"unified",lastHeartbeatAt:now,
    statsJson:{logEvidence:true},collectionPolicy:{security:true,host:true,network:false,discovery:false,logs:false},
    businesses:{create:Array.from({length:6},(_,i)=>({name:key+i,owner:"",unit:"",environment:"test",importance:"一般",rules:[]}))}}});
  const id="host:"+node.id+":sshFailures";
  const read=async()=>((await (await GET(request())).json()).rows as Review[]).find(r=>r.id===id)!;
  try{
    expect((await GET(new Request(base))).status).toBe(401);
    const data={agentId:node.id,metric:"sshFailures",value:10,threshold:10,openedAt:now,lastSeenAt:now};
    const a=await prisma.hostAlert.create({data});
    const rows=[{ip:"192.0.2.2",account:"user",count:10,success:false}];
    await saveDistribution(prisma,a.id,now,rows,10);
    const page=await (await GET(new Request(base+"?page=1&domain=host&q="+key,{headers}))).json();
    expect(page.locations).toEqual({"192.0.2.2":"归属地未知"});
    const capture=await readCapture(admin,{agentId:node.id,archive:"security",alertId:a.id});
    expect((await capture.json()).records[0].distribution.rows).toEqual(rows);
    await syncIncidents(+now);
    expect((await read()).sources).toHaveLength(7);
    expect(await total()).toBe(before+1);
    expect(await prisma.incidentSignal.count({where:{sourceId:a.id}})).toBe(0);
    await prisma.hostAlert.update({where:{id:a.id},data:{resolvedAt:now}});
    const pending=await read();
    expect(pending.state).toBe("pending");
    const decide=()=>POST(new Request(base,{headers,method:"POST",body:JSON.stringify({id,revision:pending.revision,action:"close",note:"已核查"})}));
    expect((await decide()).status).toBe(200);
    expect((await decide()).status).toBe(409);
    expect((await read()).state).toBe("done");
    const at=new Date(+now+1000);
    const b=await prisma.hostAlert.create({data:{...data,openedAt:at,lastSeenAt:at}});
    await saveDistribution(prisma,b.id,at,[{...rows[0],success:true}],10);
    await syncIncidents(+at);await syncIncidents(+at+60000);
    expect((await read()).links).toHaveLength(1);
    expect(await total()).toBe(before+1);
    expect(await prisma.incidentEmail.count({where:{activity:{incident:{signals:{some:{sourceId:b.id}}}}}})).toBe(1);
  }finally{
    await prisma.incident.deleteMany({where:{businessId:"unassigned:host:agent:"+node.id}});
    await prisma.auditLog.deleteMany({where:{targetId:{in:[id,node.id]}}});
    await prisma.hostAlert.deleteMany({where:{agentId:node.id}});
    await prisma.businessSystem.deleteMany({where:{name:{startsWith:key}}});
    await prisma.agentNode.delete({where:{id:node.id}});
    vi.unstubAllEnvs();
  }
});

it.runIf(process.env.OCULA_TEST_UNIFIED==="1")("keeps all eligible evidence IPs and separates unverified probes from direct peers",async()=>{
  const url=new URL(process.env.DATABASE_URL!);
  expect([url.hostname,url.pathname]).toEqual(["127.0.0.1","/unified"]);
  const host=randomUUID()+".example.test",now=new Date(Date.now()-10000);
  const asset=await prisma.asset.create({data:{host,exposure:"public"}});
  const ep=await prisma.apiEndpoint.create({data:{assetId:asset.id,method:"GET",normalizedPath:"/.env"}});
  const rule=await prisma.riskRule.create({data:{code:host,name:"test",description:"",category:"test",severity:"high",remediation:""}});
  const ip="8.8.8.8",other="1.1.1.1";
  const visit=(ip:string,sourceBasis:string)=>({id:randomUUID(),endpointId:ep.id,agentId:host,
    ip,sourceBasis,peerIp:sourceBasis==="peer"?ip:null,occurredAt:now,httpStatus:404,
    fingerprint:randomUUID(),observedBy:["network"],bytes:5,sensitive:0,hashes:[],resumed:false,anonymous:true,incomplete:false,alerts:[]});
  const first=visit(ip,"peer");
  try{
    await prisma.apiVisit.createMany({data:[first,visit(other,"reported")]});
    const evidence={occurredAt:now,httpStatus:404,authType:"none"};
    const fact=await prisma.riskFact.create({data:{assetId:asset.id,endpointId:ep.id,ruleId:rule.id,title:"test",severity:"high",
      evidences:{create:[{...evidence,sourceIp:other,occurredAt:new Date()},{...evidence,visitId:first.id},
        {...evidence,sourceIp:"8.8.4.4",excludedAt:new Date()}]}}});
    const cookie=SESSION_COOKIE_NAME+"="+createSessionToken(getAdminCredentials().username);
    const response=await GET(new Request("http://localhost/api/v1/review",{headers:{cookie}}));
    const rows:Review[]=(await response.json()).rows;
    const paged=async(params:string)=>(await GET(new Request("http://localhost/api/v1/review?"+params,{headers:{cookie}}))).json();
    const firstPage=await paged("page=1&pageSize=1&q="+encodeURIComponent(host)+"&stage=auto");
    expect(firstPage.rows).toHaveLength(1);
    expect(firstPage.snapshot).toBeTruthy();
    const sources=[...new Set(firstPage.rows[0].webSources.map((s:{ip:string})=>s.ip))];
    expect(Object.keys(firstPage.locations).sort()).toEqual(sources.sort());
    expect(firstPage.locations["8.8.4.4"]).toBeUndefined();
    const next=await paged("page=2&pageSize=1&snapshot="+firstPage.snapshot+"&q="+encodeURIComponent(host)+"&stage=auto");
    expect(next.snapshot).toBe(firstPage.snapshot);
    for(const page of [firstPage,next]){
      for(const source of page.rows[0].webSources)expect(page.locations[source.ip]).toBe(await ipLocation(source.ip));
    }
    expect(next.pagination.total).toBe(firstPage.pagination.total);
    expect((await paged("page=1")).snapshot).not.toBe(firstPage.snapshot);
    const probes=rows.filter(r=>r.id.startsWith("probe:")&&r.target===host);
    expect(probes.flatMap(r=>r.webSources)).toEqual(expect.arrayContaining([
      {ip,host,mode:"both"},{ip:other,host,mode:"unverified"}]));
    expect(rows.find(r=>r.facts.includes(fact.id))?.webSources).toEqual([
      {ip:other,host,mode:"unverified"},{ip,host,mode:"both"}]);
  }finally{
    await prisma.riskRule.delete({where:{id:rule.id}});
    await prisma.asset.delete({where:{id:asset.id}});
  }
});

it.runIf(process.env.OCULA_TEST_UNIFIED==="1")("orders grouped outbound evidence newest first with stable ties",async()=>{
  const url=new URL(process.env.DATABASE_URL!);
  expect([url.hostname,url.pathname]).toEqual(["127.0.0.1","/unified"]);
  const agentId=randomUUID(),now=Date.now();
  const headers={cookie:SESSION_COOKIE_NAME+"="+createSessionToken(getAdminCredentials().username)};
  try{
    await prisma.observationRisk.createMany({data:[10,0,5,0].map((minutes,i)=>{
      const at=new Date(now-minutes*60000),id=agentId+i;
      return {id,key:id,agentId,subject:agentId,kind:"egress",codes:["periodic"],evidence:{},firstAt:at,lastAt:at};
    })});
    const req=new Request("http://localhost/api/v1/review?page=1&domain=network&q="+agentId,{headers});
    const {rows}=await (await GET(req)).json() as {rows:Review[]};
    expect(rows).toHaveLength(1);
    expect(rows[0]).toMatchObject({state:"pending",count:4});
    expect(rows[0].details.map(d=>d.split(" · ").at(-1))).toEqual([1,3,2,0].map(i=>agentId+i));
  }finally{
    await prisma.observationRisk.deleteMany({where:{agentId}});
  }
});
