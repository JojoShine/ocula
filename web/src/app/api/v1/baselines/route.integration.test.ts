import { randomUUID } from "node:crypto";
import { it,expect } from "vitest";
import { createSessionToken,getAdminCredentials,SESSION_COOKIE_NAME } from "@/lib/auth";
import { analyzeBaselineWindow } from "@/lib/baseline-engine";
import { analyzeObservations } from "@/lib/observation-analysis";
import { windowReference } from "@/lib/behavior";
import { recovery } from "@/lib/incident-recovery";
import prisma from "@/lib/prisma";
import { day,step } from "@/lib/baseline-rules";
import { GET,PATCH } from "./route";

it.runIf(process.env.OCULA_TEST_UNIFIED==="1")("builds seven dimensions, isolates first sightings, reviews samples and hands off incidents",async()=>{
  const db=new URL(process.env.DATABASE_URL!);
  expect(db.hostname).toBe("127.0.0.1");expect(db.pathname).toBe("/unified");
  const uid=randomUUID();
  const agentId=(await prisma.agentNode.create({data:{name:uid,mode:"unified",tokenHash:uid,tokenPrefix:"test"}})).id;
  const businessId=(await prisma.businessSystem.create({data:{name:"业务-"+uid,unit:"",owner:"",environment:"test",importance:"normal",rules:[]}})).id;
  const asset=await prisma.asset.create({data:{host:uid+".test"}});
  const ep=await prisma.apiEndpoint.create({data:{assetId:asset.id,businessId,method:"GET",normalizedPath:"/api/lookup"}});
  const start=Date.parse("2026-12-18T10:00:00+08:00");
  const sample={agentId,endpointId:ep.id,actor:"act_1234567890abcdef1234",fingerprint:uid,identitySeen:true,httpStatus:200,
    sourceBasis:"peer",ip:"192.0.2.1",trafficClass:"user",classConfidence:"medium",classReason:"browser",uaSeen:true,learnable:true,
    bytes:100,sensitive:0,hashes:[],incomplete:false,anonymous:false,resumed:false,alerts:[]};
  for(const i of [1,2,3]){
    await prisma.apiVisit.createMany({data:[0,1].map(m=>({...sample,id:randomUUID(),occurredAt:new Date(start-i*day+100+m*step)}))});
  }
  await prisma.apiVisit.createMany({data:Array.from({length:122},(_,i)=>({...sample,id:randomUUID(),occurredAt:new Date(start+100+i)}))});
  const flow={local:"10.0.0.1",remote:"192.0.2.99",localPort:5012,remotePort:443,protocol:"TCP",tx:12,rx:5,direction:"out",
    first:start+12000,since:start+12000,last:start+25000,process:"worker"};
  const subject="TCP / 192.0.2.99 / 443";
  await prisma.egressSample.create({data:{agentId,batchId:uid,subject,protocol:"TCP",remote:flow.remote,port:443,localPort:5012,
    tx:12,rx:5,at:new Date(flow.last),first:new Date(flow.first),since:new Date(flow.since),groups:1}});
  await analyzeObservations(start+45000);
  expect((await prisma.observationRisk.findFirst({where:{agentId,subject}}))?.status).toBe("observed");
  for(let i=0;i<5;i++){
    const at=new Date(start+30000+i*60000);
    await prisma.hostSample.create({data:{agentId,at,cpu:3.5,memory:60}});
    await prisma.flowWindow.create({data:{agentId,at,start:new Date(+at-60000),batchId:randomUUID().replaceAll("-",""),rows:[flow],tx:12,rx:5,skipped:0,omitted:0}});
  }
  const analyze=(ms:number)=>prisma.$transaction(tx=>analyzeBaselineWindow(tx,ms));
  for(const d of [3,2,1])for(let i=0;i<2;i++)await analyze(start-d*day+i*step);
  await analyze(start);await analyze(start);
  expect((await windowReference(prisma,[ep.id],new Date(start+step)))?.median).toBe(1);
  const url="http://localhost/api/v1/baselines?agent="+agentId;
  const cookie=SESSION_COOKIE_NAME+"="+createSessionToken(getAdminCredentials().username);
  expect((await GET(new Request(url))).status).toBe(401);
  const get=async(q="")=>(await GET(new Request(url+q,{headers:{cookie}}))).json();
  const list=await get();
  expect(list.counts[0].objects).toBe(7);
  const obj=(await get("&kind=api&state=pending")).rows[0];
  expect(obj.pendingReason).toContain("请求");
  expect(new Date(obj.lastPending).toISOString()).toBe(new Date(start).toISOString());
  const detail=await get("&id="+obj.id);
  expect(detail.total).toBe(7);
  expect(detail.samples[0]).toMatchObject({decision:"pending",reference:{windows:6,days:3}});
  const act=(action:string,revision:number,data:object={})=>PATCH(new Request(url,{method:"PATCH",
    headers:{cookie,"content-type":"application/json"},body:JSON.stringify({action,revision,id:obj.id,note:"review",...data})}));
  const fields={at:detail.samples[0].at,sampleRevision:0};
  expect((await act("freeze",0)).ok).toBe(true);
  expect((await act("normal",1,fields)).status).toBe(409);
  expect((await act("resume",1)).ok).toBe(true);
  expect((await act("normal",2,fields)).ok).toBe(true);
  expect((await act("exclude",2,fields)).status).toBe(409);
  expect((await act("exclude",3,{...fields,sampleRevision:1})).ok).toBe(true);
  const item=await (await act("incident",4,{...fields,sampleRevision:2,businessId})).json();
  const incident=await prisma.incident.findUniqueOrThrow({where:{id:item.incidentId},include:{signals:true}});
  const now=Date.now(),watchAt=new Date(now-21*60000);
  const watched={...incident,endedAt:watchAt,watchAt};
  expect((await recovery(prisma,watched,new Date(now),new Map())).ok).toBe(false);
  const recoveryRows=[2,1].map(n=>({objectId:obj.id,at:new Date(now-5*60000*n),priority:0,decision:"ready",
    reference:detail.samples[0].reference,features:[],values:{requests:1},period:"test",reasons:[],blockers:[]}));
  await prisma.baselineSample.createMany({data:recoveryRows});
  expect((await recovery(prisma,watched,new Date(now),new Map())).ok).toBe(true);
  await prisma.baselineSample.update({where:{objectId_at:{objectId:obj.id,at:recoveryRows[1].at}},data:{decision:"pending"}});
  expect((await recovery(prisma,watched,new Date(now),new Map())).ok).toBe(false);
  expect((await act("normal",5,{...fields,sampleRevision:3})).status).toBe(409);
  expect((await act("rebuild",5)).ok).toBe(true);
  expect((await get("&id="+obj.id)).audit.length).toBe(6);
  expect((await act("watch",6,{days:0})).status).toBe(400);
  expect((await act("watch",6,{days:3})).status).toBe(200);
  expect((await act("activity",7,{name:"报名",days:7})).status).toBe(200);
  const active=await get("&id="+obj.id);
  expect(active.obj.control.until-active.obj.control.from).toBe(7*day);
  expect((await act("clear",8)).ok).toBe(true);
  expect((await act("hours",9,{start:8,end:8})).status).toBe(400);
  expect((await act("hours",9,{start:20,end:6})).ok).toBe(true);
  expect((await get("&id="+obj.id)).obj.control.mode).toBeUndefined();
},30000);

it.runIf(process.env.OCULA_TEST_UNIFIED==="1")("rechecks corrected visits, preserves manual decisions and only clears resolved risks",async()=>{
  const db=new URL(process.env.DATABASE_URL!);
  expect([db.hostname,db.pathname]).toEqual(["127.0.0.1","/unified"]);
  const {PATCH:correct}=await import("../observations/route");
  const {replayBaselines}=await import("@/lib/baseline-engine");
  const uid=randomUUID();
  const agentId=(await prisma.agentNode.create({data:{name:uid,mode:"unified",tokenHash:uid,tokenPrefix:"test"}})).id;
  const asset=await prisma.asset.create({data:{host:uid+".test"}});
  const endpointId=(await prisma.apiEndpoint.create({data:{assetId:asset.id,method:"GET",normalizedPath:"/service"}})).id;
  const at=new Date(Math.floor(Date.now()/step)*step-3*step);
  const actor="act_0123456789abcdefabcd";
  const visit={agentId,endpointId,actor,identitySeen:true,clientType:"other",sourceBasis:"peer",ip:"192.0.2.5",uaSeen:true,
    classReason:"test",trafficClass:"unknown",predicted:"unknown",learningIssue:"clear",occurredAt:at,httpStatus:200,
    bytes:30,sensitive:0,hashes:[],incomplete:false,anonymous:false,resumed:false,alerts:[],fingerprint:uid};
  await prisma.apiVisit.create({data:{...visit,id:uid}});
  const key={agentId,kind:"reading",subject:actor,firstAt:at,lastAt:at,codes:["cross"],evidence:{}};
  const risk=await prisma.observationRisk.create({data:{...key,key:uid}});
  await prisma.$transaction(tx=>analyzeBaselineWindow(tx,+at));
  const lookup=(kind:string,cohort:string)=>prisma.baselineSample.findFirstOrThrow({where:{at,object:{agentId,kind,cohort}}});
  const prior=await lookup("api","unknown");
  expect(prior.decision).toBe("blocked");
  const manual=await lookup("ip","unknown");
  await prisma.baselineSample.update({where:{objectId_at:{objectId:manual.objectId,at}},data:{decision:"excluded",revision:1}});
  const cookie=SESSION_COOKIE_NAME+"="+createSessionToken(getAdminCredentials().username);
  const change=async(data:object)=>{
    const res=await correct(new Request("http://localhost/api/v1/observations",{method:"PATCH",headers:{cookie,"content-type":"application/json"},
      body:JSON.stringify({...data,note:"review"})}));
    expect(res.status).toBe(200);
    await replayBaselines(10);
  };
  await change({action:"correct",agentId,endpointId,clientType:"other",category:"user"});
  expect((await lookup("api","unknown")).decision).toBe("moved");
  const moved=await lookup("api","user");
  expect(moved.blockers).toEqual(["风险或异常访问"]);
  expect((await lookup("ip","unknown")).decision).toBe("excluded");
  expect(await prisma.baselineSample.count({where:{at,object:{agentId,kind:"ip"}}})).toBe(1);
  await change({action:"review",id:risk.id,status:"dismissed"});
  expect(await lookup("api","user")).toMatchObject({decision:"ready",revision:1,blockers:[]});
  await change({action:"correct",agentId,endpointId,clientType:"other",category:"user"});
  expect((await lookup("api","user")).revision).toBe(1);
  expect(await prisma.auditLog.count({where:{targetId:moved.objectId,action:"baseline.recheck"}})).toBe(2);
  await prisma.apiVisit.update({where:{id:uid},data:{learningIssue:"signal"}});
  await change({action:"correct",agentId,endpointId,clientType:"other",category:"user"});
  expect((await lookup("api","user")).decision).toBe("blocked");
},30000);

it.runIf(process.env.OCULA_TEST_UNIFIED==="1")("compares API, sensitive reads and egress only against admitted matching periods",async()=>{
  const db=new URL(process.env.DATABASE_URL!);
  expect([db.hostname,db.pathname]).toEqual(["127.0.0.1","/unified"]);
  const {profiles}=await import("@/lib/observation-analysis");
  const {outboundBases}=await import("@/lib/traffic-insights");
  const uid=randomUUID(),actor="act_abc123456789abcdef12",subject="TCP / 192.0.2.43 / 443";
  const agentId=(await prisma.agentNode.create({data:{name:uid,mode:"unified",tokenHash:uid,tokenPrefix:"test"}})).id;
  const asset=await prisma.asset.create({data:{host:uid+".test"}});
  const ep=await prisma.apiEndpoint.create({data:{assetId:asset.id,method:"GET",normalizedPath:"/report"}});
  const now=Date.parse("2026-12-18T10:45:00+08:00");
  const visit={agentId,actor,endpointId:ep.id,sourceBasis:"peer",ip:"192.0.2.1",identitySeen:true,httpStatus:200,
    trafficClass:"user",classConfidence:"medium",classReason:"browser",uaSeen:true,bytes:20,learnable:true,
    sensitive:1,incomplete:false,anonymous:false,resumed:false,alerts:[],fingerprint:uid};
  const sample={period:"工作日",reference:{},features:[],reasons:[],blockers:[],decision:"ready",priority:0};
  const objects=await Promise.all([["api",ep.id],["actor",actor],["network",subject]].map(([kind,key])=>
    prisma.baselineObject.create({data:{id:randomUUID(),agentId,kind,subject:key,cohort:kind==="network"?"公网":"user",
      label:key,zone:"",latest:new Date(now)}})));
  for(const d of [1,2,3,5])for(const offset of [0,30,60,90]){
    const at=new Date(now-d*day+(offset-45)*60000);
    const n=offset>=60||d===5?99:2;
    await prisma.baselineSample.createMany({data:objects.map(o=>({...sample,objectId:o.id,at,values:{tx:n}}))});
    await prisma.apiVisit.createMany({data:Array.from({length:n},(_,i)=>({...visit,id:randomUUID(),occurredAt:at,hashes:["h"+i]}))});
    await prisma.egressSample.create({data:{agentId,subject,at,batchId:randomUUID(),remote:"192.0.2.43",port:443,
      protocol:"TCP",localPort:54321,first:at,since:at,tx:n,rx:1,groups:1}});
  }
  await prisma.apiVisit.create({data:{...visit,id:randomUUID(),occurredAt:new Date(now-1000),hashes:Array.from({length:25},(_,i)=>"v"+i)}});
  const get=async()=>[(await windowReference(prisma,ep.id,new Date(now),agentId))?.median,
    (await profiles(prisma,now,agentId))[0].baseline?.median,
    (await outboundBases(prisma,now,agentId)).get(agentId+"/"+subject)?.median];
  expect(await get()).toEqual([2,2,2]);
  const where={agentId};
  await prisma.baselineObject.updateMany({where,data:{control:{start:8,end:18}}});
  expect(await get()).toEqual([50.5,50.5,50.5]);
  await prisma.baselineObject.updateMany({where,data:{control:{since:now-day}}});
  expect(await get()).toEqual([undefined,undefined,undefined]);
  await prisma.baselineObject.updateMany({where,data:{control:{mode:"activity",from:now-1000,until:now+day,name:"临时活动"}}});
  expect(await get()).toEqual([undefined,undefined,undefined]);
},30000);

it.runIf(process.env.OCULA_TEST_UNIFIED==="1")("compares completed windows on day one and keeps unclassified traffic separate",async()=>{
  const db=new URL(process.env.DATABASE_URL!);
  expect([db.hostname,db.pathname]).toEqual(["127.0.0.1","/unified"]);
  const uid=randomUUID(),start=Math.floor(Date.now()/step)*step-7*step;
  const agentId=(await prisma.agentNode.create({data:{name:uid,mode:"unified",tokenHash:uid,tokenPrefix:"test"}})).id;
  const asset=await prisma.asset.create({data:{host:uid+".test"}});
  const ep=await prisma.apiEndpoint.create({data:{assetId:asset.id,method:"GET",normalizedPath:"/daily"}});
  const visit={agentId,endpointId:ep.id,sourceBasis:"peer",ip:"192.0.2.1",identitySeen:false,httpStatus:200,
    classConfidence:"medium",classReason:"browser",uaSeen:true,bytes:20,learnable:true,sensitive:0,hashes:[],
    incomplete:false,anonymous:false,resumed:false,alerts:[],fingerprint:uid};
  for(let i=0;i<=6;i++){
    const at=start+i*step;
    await prisma.apiVisit.createMany({data:["user","unknown"].flatMap(trafficClass=>
      Array.from({length:trafficClass==="user"?1:2},()=>({...visit,trafficClass,id:randomUUID(),occurredAt:new Date(at+100)})))});
    await prisma.$transaction(tx=>analyzeBaselineWindow(tx,at));
  }
  const cookie=SESSION_COOKIE_NAME+"="+createSessionToken(getAdminCredentials().username);
  const res=await GET(new Request("http://localhost/api/v1/baselines?kind=api&state=observe&agent="+agentId,{headers:{cookie}}));
  expect(res.status).toBe(200);
  const list=await res.json();
  expect(list.counts[0]).toMatchObject({covered:0,total:2,blocked:1});
  expect(list.rows).toContainEqual(expect.objectContaining({eligible:6,elapsed:6*step,confidence:"low",basis:"recent"}));
  for(const cohort of ["user","unknown"]){
    const sample=await prisma.baselineSample.findFirstOrThrow({where:{at:new Date(start+6*step),object:{agentId,kind:"api",cohort}}});
    expect(sample).toMatchObject({decision:cohort==="user"?"ready":"blocked",reference:{
      observationOnly:cohort==="unknown",windows:6,metrics:{requests:{median:cohort==="user"?1:2}}}});
  }
},30000);

it.runIf(process.env.OCULA_TEST_UNIFIED==="1")("counts recent deviations by object and keeps the detail in the same time range",async()=>{
  const db=new URL(process.env.DATABASE_URL!);
  expect([db.hostname,db.pathname]).toEqual(["127.0.0.1","/unified"]);
  const agentId=randomUUID(),id=agentId.replaceAll("-","").repeat(2),now=Date.now();
  const cookie=SESSION_COOKIE_NAME+"="+createSessionToken(getAdminCredentials().username);
  const get=async(q:string)=>(await GET(new Request("http://localhost/api/v1/baselines?agent="+agentId+q,{headers:{cookie}}))).json();
  const sample={period:"工作日",values:{requests:1000},features:[],reference:{state:"stable"},blockers:[],decision:"pending"};
  await prisma.baselineObject.create({data:{agentId,id,kind:"api",subject:id,label:"test",cohort:"user",zone:"",
    latest:new Date(now-step),samples:{create:[1,2,300].map((i,n)=>({...sample,priority:n+1,reasons:["reason "+n],at:new Date(now-step*i)}))}}});
  try{
    expect(await get("&summary=1")).toMatchObject({objects:1,urgent:1,windows:2});
    const result=await get("&state=recent");
    expect(result.rows[0]).toMatchObject({peak:2,recentCount:2,pending:3,pendingReason:"reason 0"});
    expect((await get("&state=recent&id="+id)).total).toBe(2);
    expect((await get("&state=pending&id="+id+"&pending=1")).total).toBe(3);
  }finally{await prisma.baselineObject.delete({where:{id}});}
});

it.runIf(process.env.OCULA_TEST_UNIFIED==="1")("does not use the few quiet business windows as a normal traffic baseline",async()=>{
  const db=new URL(process.env.DATABASE_URL!);
  expect([db.hostname,db.pathname]).toEqual(["127.0.0.1","/unified"]);
  const uid=randomUUID(),start=Date.parse("2026-12-31T09:10:00+08:00");
  const agentId=(await prisma.agentNode.create({data:{name:uid,mode:"unified",tokenHash:uid,tokenPrefix:"test"}})).id;
  const businessId=(await prisma.businessSystem.create({data:{name:uid,unit:"",owner:"",environment:"test",importance:"normal",rules:[]}})).id;
  const asset=await prisma.asset.create({data:{host:uid+".test"}});
  const {objectId}=await import("@/lib/baseline-collect");
  const {periodAt}=await import("@/lib/baseline-rules");
  const id=objectId("business",agentId,businessId,"user");
  try{
    const history=[1,2,3,7,8,9,10].flatMap(d=>Array.from({length:10},(_,i)=>{
      const time=start-d*day+(i-2)*step;
      const quiet=i===0&&d===1;
      return {at:new Date(time),period:periodAt(time,{}),decision:quiet?"ready":"blocked",
        blockers:quiet?[]:["流量用途待核实","存在其他安全信号或未核实字段"],
        values:quiet?{requests:1,apis:1,bytes:96}:{requests:39,apis:13,bytes:133516},reference:{},features:[],priority:0};
    }));
    for(let i=0;i<8;i++){
      const time=start-(1+i%3)*day+(20+i)*step;
      history.push({...history[0],at:new Date(time),period:periodAt(time,{})});
    }
    await prisma.baselineObject.create({data:{id,agentId,businessId,kind:"business",cohort:"user",subject:businessId,
      label:uid,zone:"",latest:new Date(start-step),samples:{create:history}}});
    for(let i=0;i<15;i++){
      const ep=await prisma.apiEndpoint.create({data:{assetId:asset.id,businessId,method:"GET",normalizedPath:"/items/"+i}});
      await prisma.apiVisit.create({data:{agentId,endpointId:ep.id,occurredAt:new Date(start+1000),httpStatus:200,
        id:randomUUID(),fingerprint:randomUUID(),identitySeen:false,trafficClass:"user",classConfidence:"low",
        classReason:"browser",learningIssue:"field",sourceBasis:"peer",ip:"192.0.2.1",uaSeen:true,bytes:10000,sensitive:0,hashes:[],
        incomplete:false,anonymous:false,resumed:false,alerts:[]}});
    }
    await prisma.$transaction(tx=>analyzeBaselineWindow(tx,start));
    const sample=await prisma.baselineSample.findUniqueOrThrow({where:{objectId_at:{objectId:id,at:new Date(start)}}});
    expect(sample).toMatchObject({decision:"blocked",priority:0,reasons:[],values:{apis:15},
      reference:{state:"learning",confidence:"low",eligible:9,coverage:{admitted:1,total:70,days:7}}});
    expect(sample.reference).not.toHaveProperty("metrics.bytes");
    const cookie=SESSION_COOKIE_NAME+"="+createSessionToken(getAdminCredentials().username);
    const detail=async()=>await (await GET(new Request("http://localhost/api/v1/baselines?id="+id,{headers:{cookie}}))).json();
    expect((await detail()).samples[0].observed).toMatchObject({requests:39,apis:13,bytes:133516});
    await prisma.baselineSample.update({where:{objectId_at:{objectId:id,at:new Date(start)}},
      data:{decision:"pending",priority:1,reference:{state:"stable",metrics:{},windows:9,days:6}}});
    const page=await (await GET(new Request("http://localhost/api/v1/baselines?kind=business&agent="+agentId,{headers:{cookie}}))).json();
    expect(page.rows[0].pendingCoverage).toMatchObject({admitted:1,total:70});
    expect((await detail()).samples[0]).toMatchObject({decision:"pending",reference:{state:"stable"},observed:{admitted:1,total:70,bytes:133516}});
    // Simulate resolved classification issues. Only newly admitted windows feed the next reference.
    await prisma.baselineSample.updateMany({where:{objectId:id,decision:"blocked",at:{lt:new Date(start)}},data:{decision:"ready",blockers:[]}});
    const next=new Date(start+step);
    const first=await prisma.apiVisit.findFirstOrThrow({where:{agentId}});
    await prisma.apiVisit.create({data:{...first,id:randomUUID(),fingerprint:randomUUID(),occurredAt:next,alerts:[]}});
    await prisma.$transaction(tx=>analyzeBaselineWindow(tx,+next));
    const restored=await prisma.baselineSample.findUniqueOrThrow({where:{objectId_at:{objectId:id,at:next}}});
    expect(restored.reference).toMatchObject({basis:"hour",confidence:"high",coverage:{admitted:70,total:70},
      metrics:{bytes:{median:133516},requests:{median:39}}});
  }finally{
    await prisma.baselineObject.deleteMany({where:{agentId}});
    await prisma.asset.delete({where:{id:asset.id}});
    await prisma.businessSystem.delete({where:{id:businessId}});
    await prisma.agentNode.delete({where:{id:agentId}});
  }
},30000);
