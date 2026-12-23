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

it.runIf(process.env.OCULA_TEST_UNIFIED==="1")("links decisions atomically and observes only the matching cycle",async()=>{
  const db=new URL(process.env.DATABASE_URL!);
  expect([db.hostname,db.pathname]).toEqual(["127.0.0.1","/unified"]);
  const {GET:brief}=await import("../workbench/route");
  const {GET:detail,PATCH}=await import("../facts/[id]/route");
  const cookie=SESSION_COOKIE_NAME+"="+createSessionToken(getAdminCredentials().username);
  const headers={cookie,"content-type":"application/json"};
  const url="http://localhost/api/v1/incidents";
  const uid=randomUUID();
  const rule=await prisma.riskRule.create({data:{code:uid,name:uid,category:"test",description:"",severity:"high",remediation:""}});
  const asset=await prisma.asset.create({data:{host:uid+".invalid"}});
  const start=Date.now()-3600000;
  const at=(m:number)=>new Date(start+m*60000);
  const create=async(minute:number,ruleId=rule.id)=>{
    const ep=await prisma.apiEndpoint.create({data:{assetId:asset.id,method:"GET",normalizedPath:"/"+randomUUID(),observedPort:443}});
    return prisma.riskFact.create({data:{assetId:asset.id,endpointId:ep.id,ruleId,title:"测试风险",severity:"high",
      firstSeenAt:at(minute),lastSeenAt:at(minute),evidences:{create:{occurredAt:at(minute),authType:"unknown",httpStatus:200,matchedCount:1}}}});
  };
  const incident=(id:string)=>prisma.incident.findFirstOrThrow({where:{signals:{some:{sourceId:id}}},orderBy:{openedAt:"desc"},include:{signals:true}});
  const totals=async()=>(await brief(new Request(url,{headers}))).json();
  const patch=async(id:string,status:string)=>expect((await PATCH(new Request(url,{headers,method:"PATCH",body:JSON.stringify({status})}),
    {params:Promise.resolve({id})})).status).toBe(200);
  let temporaryRule:string|undefined;
  const before=await totals();
  const one=await create(0),two=await create(1),three=await create(2);
  try{
    await syncIncidents(+at(3));
    const item=await incident(one.id);
    const read=async()=>(await GET(new Request(url+"?id="+item.id,{headers}))).json();
    expect((await read()).riskProgress).toMatchObject({total:3,resolved:0});
    expect((await totals()).pendingTotal).toBe(before.pendingTotal+1);
    const fact=await detail(new Request(url,{headers}),{params:Promise.resolve({id:one.id})});
    expect((await fact.json()).fact.incidents).toMatchObject([{id:item.id}]);
    const decision=(sourceId:string,resolution:string)=>({signalId:item.signals.find(s=>s.sourceId===sourceId)!.id,
      occurrenceCount:1,status:"open",resolution});
    const close=(decisions:unknown[])=>POST(new Request(url,{headers,method:"POST",body:JSON.stringify({id:item.id,
      revision:item.revision,action:"manualClose",body:"测试处置",decisions})}));
    const first=decision(one.id,"false_positive"),second=decision(two.id,"fixed");
    expect((await close([first,first])).status).toBe(400);
    expect((await close([first,{...second,occurrenceCount:0}])).status).toBe(409);
    expect((await read()).riskProgress.resolved).toBe(0);
    expect((await close([first,second])).status).toBe(200);
    expect(await read()).toMatchObject({stage:"closed",activeCount:1,riskProgress:{resolved:2}});
    expect((await totals()).pendingTotal).toBe(before.pendingTotal+1);
    expect(await prisma.riskFact.findUnique({where:{id:three.id}})).toMatchObject({status:"open"});
    await patch(three.id,"accepted");
    await syncIncidents(+at(4));
    expect((await totals()).pendingTotal).toBe(before.pendingTotal);
    const fixed=await create(6);
    await syncIncidents(+at(6));
    await patch(fixed.id,"fixed");
    await syncIncidents(+at(7));
    expect((await incident(fixed.id)).stage).toBe("watching");
    await syncIncidents(+at(17));
    expect((await incident(fixed.id)).stage).toBe("closed");
    const accepted=await create(18);
    await syncIncidents(+at(18));
    await patch(accepted.id,"accepted");
    await syncIncidents(+at(19));
    expect(await incident(accepted.id)).toMatchObject({stage:"closed",verifiedAt:null});
    const fp=await create(20);
    await syncIncidents(+at(20));
    await patch(fp.id,"false_positive");
    await syncIncidents(+at(21));
    expect(await incident(fp.id)).toMatchObject({stage:"closed",falsePositive:true});
    const recurring=await create(23);
    await syncIncidents(+at(23));
    const old=await incident(recurring.id);
    await patch(recurring.id,"fixed");
    await syncIncidents(+at(24));
    await prisma.riskFact.update({where:{id:recurring.id},data:{status:"reopened",reopenCount:1,lastSeenAt:at(25)}});
    await syncIncidents(+at(25));
    expect(await incident(recurring.id)).toMatchObject({stage:"pending",previousId:old.id});
    expect(await prisma.incident.findUnique({where:{id:old.id}})).toMatchObject({stage:"closed",verifiedAt:null});
    await patch(recurring.id,"accepted");
    await syncIncidents(+at(26));
    const mixed=await create(27);
    await syncIncidents(+at(27));
    const mix=await incident(mixed.id);
    await prisma.incidentSignal.create({data:{incidentId:mix.id,kind:"traffic",sourceId:"5xx",fingerprint:"5xx",title:"5xx",detail:"",
      severity:"high",openedAt:at(27),lastSeenAt:at(27),observedAt:at(27),endedAt:at(28)}});
    await patch(mixed.id,"fixed");
    await syncIncidents(+at(28));
    await syncIncidents(+at(39));
    expect(await incident(mixed.id)).toMatchObject({stage:"watching",closedAt:null});
    const {advanceWorkflows}=await import("@/lib/incident-recovery");
    const healthy={known:100,failures:0};
    await prisma.$transaction(tx=>advanceWorkflows(tx,at(40),new Map([[mix.businessId,[healthy,healthy]]])));
    expect((await incident(mixed.id)).stage).toBe("closed");

    const attackCode="SQLI_ATTACK_DETECTED";
    const attackRule=await prisma.riskRule.findUnique({where:{code:attackCode}});
    const attempt=attackRule??await prisma.riskRule.create({data:{code:attackCode,name:uid,category:"test",description:"",severity:"high",remediation:""}});
    if(!attackRule)temporaryRule=attempt.id;
    {
      const attack=await create(42,attempt.id);
      await syncIncidents(+at(42));
      await syncIncidents(+at(53));
      expect((await incident(attack.id)).stage).toBe("pending");
      for(const t of [46,51])await prisma.apiVisit.create({data:{id:randomUUID(),endpointId:attack.endpointId,agentId:uid,
        occurredAt:at(t),httpStatus:200,fingerprint:uid,hashes:[],bytes:10,sensitive:0,anonymous:true,resumed:false,incomplete:false,alerts:[]}});
      await syncIncidents(+at(54));
      expect(await incident(attack.id)).toMatchObject({stage:"closed",verifiedAt:null});
      expect(await prisma.riskFact.findUnique({where:{id:attack.id}})).toMatchObject({status:"observing"});
    }
  }finally{
    const facts=await prisma.riskFact.findMany({where:{assetId:asset.id}});
    const ids=facts.map(f=>f.id);
    const cases=await prisma.incident.findMany({where:{signals:{some:{sourceId:{in:ids}}}}});
    await prisma.auditLog.deleteMany({where:{targetId:{in:[...ids,...cases.map(i=>i.id)]}}});
    await prisma.incident.deleteMany({where:{id:{in:cases.map(i=>i.id)}}});
    await prisma.asset.delete({where:{id:asset.id}});
    await prisma.riskRule.delete({where:{id:rule.id}});
    if(temporaryRule)await prisma.riskRule.delete({where:{id:temporaryRule}});
  }
},20000);
