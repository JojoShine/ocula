import { randomUUID } from "node:crypto";
import { it, expect } from "vitest";
import { createSessionToken, getAdminCredentials, SESSION_COOKIE_NAME } from "@/lib/auth";
import { syncIncidents } from "@/lib/incident-scheduler";
import { unlinkedAlerts } from "@/lib/alert-scope";
import prisma from "@/lib/prisma";
import { GET, POST } from "./route";

it.runIf(process.env.OCULA_TEST_UNIFIED==="1")("closes only the case, keeps monitoring and tracks new or recurring alerts",async()=>{
  const db=new URL(process.env.DATABASE_URL!);
  expect([db.hostname,db.pathname]).toEqual(["127.0.0.1","/unified"]);
  const uid=randomUUID();
  const admin=getAdminCredentials().username;
  const cookie=SESSION_COOKIE_NAME+"="+createSessionToken(admin);
  const url="http://localhost/api/v1/incidents";
  const list=async(status:string)=>(await GET(new Request(url+"?businessId="+uid+"&status="+status,{headers:{cookie}}))).json();
  const close=(id:string,revision:number,body="转交值班跟进",auth=cookie)=>POST(new Request(url,{
    method:"POST",headers:{cookie:auth,"content-type":"application/json"},body:JSON.stringify({id,revision,action:"manualClose",body}),
  }));
  const start=Date.now()-600000;
  const at=(minute:number)=>new Date(start+minute*60000);
  const business=await prisma.businessSystem.create({data:{id:uid,name:uid,owner:"",unit:"",environment:"test",importance:"一般",rules:[],
    monitors:{create:{name:uid,host:uid+".invalid",kind:"https",port:443,path:"/",ifIndex:0}}},include:{monitors:true}});
  const monitorId=business.monitors[0].id;
  const alert=(minute:number,metric="down")=>prisma.hostAlert.create({data:{monitorId,metric,threshold:3,openedAt:at(minute),lastSeenAt:at(minute)}});
  const worker=await prisma.incidentMember.create({data:{username:uid,role:"owner",passwordHash:"unused",businessIds:[uid]}});
  const member=SESSION_COOKIE_NAME+"="+createSessionToken(uid,3600,Date.now(),{memberId:worker.id,revision:0});
  try {
    const first=await alert(0);
    await syncIncidents(+at(0));
    const {id,revision}=await prisma.incident.findFirstOrThrow({where:{businessId:uid}});
    expect((await close(id,revision," ")).status).toBe(400);
    expect((await close(id,revision,"跟进",member)).status).toBe(403);
    expect((await close(id,revision)).status).toBe(200);
    expect((await close(id,revision)).status).toBe(409);
    expect((await close(id,revision+1)).status).toBe(403);
    await syncIncidents(+at(1));
    expect((await list("open")).total).toBe(0);
    expect((await list("active")).rows).toMatchObject([{id,stage:"closed",endedAt:null,verifiedAt:null,dueAt:null}]);
    expect(await prisma.hostAlert.count({where:{...(await unlinkedAlerts()).hosts,monitorId,ackAt:null}})).toBe(1);
    expect(await prisma.incidentActivity.findMany({where:{incidentId:id,action:"manualClose"}})).toMatchObject([
      {actor:admin,body:expect.stringContaining("转交值班跟进")}]);
    expect(await prisma.auditLog.count({where:{actor:admin,targetId:id,action:"incidents.manualClose"}})).toBe(1);
    const second=await alert(2,"latency");
    await syncIncidents(+at(2));
    const next=(await list("open")).rows[0];
    expect(next.id).not.toBe(id);
    expect(next.count).toBe(1);
    await prisma.hostAlert.updateMany({where:{id:{in:[first.id,second.id]}},data:{resolvedAt:at(3)}});
    await syncIncidents(+at(3));
    expect((await list("active")).total).toBe(0);
    expect((await close(next.id,next.revision)).status).toBe(409);
    expect((await close(next.id,(await list("open")).rows[0].revision)).status).toBe(200);
    expect((await list("closed")).total).toBe(2);
    await alert(4);
    await syncIncidents(+at(4));
    expect((await list("open")).rows).toMatchObject([{stage:"pending",previousId:id}]);
  } finally {
    const cases=await prisma.incident.findMany({where:{businessId:uid},select:{id:true}});
    await prisma.auditLog.deleteMany({where:{targetId:{in:cases.map(c=>c.id)}}});
    await prisma.incident.deleteMany({where:{businessId:uid}});
    await prisma.incidentMember.delete({where:{id:worker.id}});
    await prisma.serviceMonitor.delete({where:{id:monitorId}});
    await prisma.businessSystem.delete({where:{id:uid}});
  }
});

it.runIf(process.env.OCULA_TEST_UNIFIED==="1")("shows the same episode's review without rewriting or auto-closing the incident",async()=>{
  const db=new URL(process.env.DATABASE_URL!);
  expect([db.hostname,db.pathname]).toEqual(["127.0.0.1","/unified"]);
  const cookie=SESSION_COOKIE_NAME+"="+createSessionToken(getAdminCredentials().username);
  const code="STACK_TRACE_LEAK";
  const existing=await prisma.riskRule.findUnique({where:{code}});
  const rule=existing??await prisma.riskRule.create({data:{code,name:"堆栈泄露",category:"info_exposure",
    severity:"medium",description:"",remediation:""}});
  const asset=await prisma.asset.create({data:{host:randomUUID()+".test",
    endpoints:{create:{normalizedPath:"/test",method:"GET",observedPort:80}}},include:{endpoints:true}});
  const now=new Date();
  const fact=await prisma.riskFact.create({data:{assetId:asset.id,endpointId:asset.endpoints[0].id,ruleId:rule.id,
    title:"原始堆栈告警",severity:"medium",firstSeenAt:now,lastSeenAt:now,
    evidences:{create:{occurredAt:now,authType:"unknown",httpStatus:405,matchedCount:1}}}});
  const where={signals:{some:{sourceId:fact.id}}};
  try {
    await syncIncidents();
    const {id}=await prisma.incident.findFirstOrThrow({where});
    const read=async()=>(await GET(new Request("http://localhost/api/v1/incidents?id="+id,{headers:{cookie}}))).json();
    expect(await read()).toMatchObject({closureHint:false,severity:"medium"});
    const after={title:"HTTP 405 默认错误页",severity:"low",status:"observing"};
    const reason="没有堆栈证据";
    await prisma.riskFact.update({where:{id:fact.id},data:after});
    await prisma.auditLog.create({data:{actor:"test",targetId:fact.id,targetType:"risk_fact",action:"fact.review.v1",detailJson:{reason,after}}});
    expect((await read()).closureHint).toBe(false);
    await syncIncidents();
    const detail=await read();
    expect(detail).toMatchObject({closureHint:true,severity:"low",closedAt:null,
      signals:[{title:fact.title,review:{...after,code,reason,canOpen:true}}]});
    expect(detail.diagnosis.tips.join(" ")).toContain("调用栈帧");
    await prisma.riskFact.update({where:{id:fact.id},data:{status:"false_positive",excludedAt:new Date()}});
    const excluded=await read();
    expect(excluded).toMatchObject({closureHint:true,signals:[{review:{status:"false_positive",canOpen:false}}]});
    expect(excluded.signals[0].review.reason).toBeUndefined();
    await prisma.riskFact.update({where:{id:fact.id},data:{status:"reopened",reopenCount:1,excludedAt:null}});
    const historical=await read();
    expect(historical.closureHint).toBe(false);
    expect(historical.signals[0].review).toBeUndefined();
  } finally {
    await prisma.incident.deleteMany({where});
    await prisma.auditLog.deleteMany({where:{targetId:fact.id}});
    await prisma.asset.delete({where:{id:asset.id}});
    if(!existing)await prisma.riskRule.delete({where:{id:rule.id}});
  }
});
