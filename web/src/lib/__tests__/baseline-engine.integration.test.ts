import { randomUUID } from "node:crypto";
import { expect,it,vi } from "vitest";
import prisma from "../prisma";
import * as collector from "../baseline-collect";
import { analyzeBaselineWindow,runBaselines } from "../baseline-engine";
import { day,step } from "../baseline-rules";

it.runIf(process.env.OCULA_TEST_UNIFIED==="1")("compares process destinations against all admitted windows, excluding unreviewed sightings",async()=>{
  const db=new URL(process.env.DATABASE_URL!);
  expect([db.hostname,db.pathname]).toEqual(["127.0.0.1","/unified"]);
  const uid=randomUUID(),start=Date.parse("2026-12-18T10:00:00+08:00");
  const agentId=(await prisma.agentNode.create({data:{name:uid,mode:"unified",tokenHash:uid,tokenPrefix:"test"}})).id;
  const id=collector.objectId("process",agentId,"worker","公网");
  try{
    const history=Array.from({length:30},(_,i)=>({
      at:new Date(start-(3-Math.floor(i/10))*day+(i%10)*step),period:"工作日",values:{tx:12},priority:i===1?1:0,
      features:["TCP / 192.0.2."+(i===0?1:i===1?2:3)+" / 443"],reference:{},decision:i===1?"pending":"ready",
    }));
    await prisma.baselineObject.create({data:{id,agentId,kind:"process",cohort:"公网",zone:"公网",subject:"worker",label:"worker",
      latest:history[29].at,samples:{create:history}}});
    const rows=[1,2].map(i=>({local:"10.0.0.1",remote:"192.0.2."+i,localPort:5000+i,remotePort:443,protocol:"TCP",
      tx:6,rx:5,direction:"out",first:start+1000,since:start+1000,last:start+2000,process:"worker"}));
    await prisma.flowWindow.create({data:{agentId,at:new Date(start+30000),start:new Date(start),batchId:uid.replaceAll("-",""),rows,tx:12,rx:10,skipped:0,omitted:0}});
    await prisma.$transaction(tx=>analyzeBaselineWindow(tx,start));
    const sample=await prisma.baselineSample.findFirstOrThrow({where:{objectId:id,at:new Date(start)}});
    expect(sample.reference).toMatchObject({basis:"hour",windows:29});
    expect(sample.reasons).toEqual(["该进程同期新增公网目标 1 个"]);
  }finally{
    await prisma.baselineObject.deleteMany({where:{agentId}});
    await prisma.agentNode.delete({where:{id:agentId}});
  }
});

it.runIf(process.env.OCULA_TEST_UNIFIED==="1")("keeps completed windows on failure and excludes only matching rechecks",async()=>{
  const db=new URL(process.env.DATABASE_URL!);
  expect([db.hostname,db.pathname]).toEqual(["127.0.0.1","/unified"]);
  const uid=randomUUID();
  const agentId=(await prisma.agentNode.create({data:{name:uid,mode:"unified",tokenHash:uid,tokenPrefix:"test"}})).id;
  const asset=await prisma.asset.create({data:{host:uid+".test"}});
  const endpointId=(await prisma.apiEndpoint.create({data:{assetId:asset.id,method:"GET",normalizedPath:"/windows"}})).id;
  const last=(await prisma.baselineSample.aggregate({_max:{at:true}}))._max.at;
  const start=Math.max(Math.floor(Date.now()/step)*step,last?+last+step:0);
  const time=(n:number)=>new Date(start+n*step);
  const now=+time(4)+120000;
  const sample=(n:number)=>prisma.baselineSample.findFirst({where:{object:{agentId,kind:"api"},at:time(n)}});
  const collect=collector.collect;
  const spy=vi.spyOn(collector,"collect");
  try{
    await prisma.apiVisit.createMany({data:[0,1,2,3,8].map(i=>({id:randomUUID(),agentId,endpointId,occurredAt:time(i),
      fingerprint:uid,httpStatus:200,trafficClass:"user",classConfidence:"medium",classReason:"browser",uaSeen:true,
      sourceBasis:"peer",ip:"192.0.2.1",learnable:true,bytes:100,sensitive:0,hashes:[],incomplete:false,anonymous:false,resumed:false,alerts:[]}))});
    await prisma.$transaction(tx=>analyzeBaselineWindow(tx,start));
    await prisma.baselineRecheck.createMany({data:[{agentId,at:time(0),scope:"api"},{agentId,at:time(1),scope:"network"}]});
    spy.mockImplementationOnce(collect).mockRejectedValueOnce(new Error("interrupted"));
    await expect(runBaselines(now)).rejects.toThrow("interrupted");
    expect(await sample(1)).toMatchObject({reference:{windows:0}});
    expect(await sample(2)).toBeNull();
    spy.mockClear();
    await runBaselines(now);
    expect(spy.mock.calls.map(c=>c[1])).toEqual([+time(2),+time(3)]);
    expect(await sample(2)).toMatchObject({reference:{windows:1}});
    expect(await sample(3)).toMatchObject({reference:{windows:2}});
    await runBaselines(+time(9)+120000);
    expect(await sample(8)).toMatchObject({reference:{windows:3}});
  }finally{
    spy.mockRestore();
    await prisma.baselineRecheck.deleteMany({where:{agentId}});
    await prisma.baselineObject.deleteMany({where:{agentId}});
    await prisma.asset.delete({where:{id:asset.id}});
    await prisma.agentNode.delete({where:{id:agentId}});
  }
},30000);

it.runIf(process.env.OCULA_TEST_UNIFIED==="1")("learns clean requests in mixed windows without trusting log identities or unsafe requests",async()=>{
  const db=new URL(process.env.DATABASE_URL!);
  expect([db.hostname,db.pathname]).toEqual(["127.0.0.1","/unified"]);
  const uid=randomUUID(),start=Date.parse("2026-12-31T09:10:00+08:00");
  const agentId=(await prisma.agentNode.create({data:{name:uid,mode:"unified",tokenHash:uid,tokenPrefix:"test"}})).id;
  const asset=await prisma.asset.create({data:{host:uid+".test"}});
  const businessId=(await prisma.businessSystem.create({data:{name:uid,unit:"",owner:"",environment:"test",importance:"normal",rules:[]}})).id;
  const endpointId=(await prisma.apiEndpoint.create({data:{assetId:asset.id,businessId,method:"GET",normalizedPath:"/app/orders"}})).id;
  const id=collector.objectId("api",agentId,endpointId,"user");
  try{
    const base={agentId,endpointId,trafficClass:"user",classConfidence:"low",classReason:"app",clientType:"app",
      httpStatus:200,learningIssue:"clear",fingerprint:uid,sourceBasis:"peer",ip:"192.0.2.1",uaSeen:true,
      bytes:100,sensitive:0,hashes:[],incomplete:false,anonymous:false,resumed:false,alerts:[],observedBy:["log:test"]};
    for(let i=0;i<9;i++){
      const at=new Date(start+i*step);
      await prisma.apiVisit.createMany({data:[
        base,{...base,identitySeen:true,actor:"act_01234567890123456789",observedBy:["network"],bytes:200},
        {...base,learningIssue:"signal",bytes:9000},{...base,incomplete:true,bytes:5000},
      ].map(v=>({...v,id:randomUUID(),occurredAt:at}))});
      await prisma.$transaction(tx=>analyzeBaselineWindow(tx,+at));
      if(i<2)await prisma.baselineSample.update({where:{objectId_at:{objectId:id,at}},data:{decision:i?"excluded":"pending"}});
    }
    const at=new Date(start+8*step);
    const s=await prisma.baselineSample.findUniqueOrThrow({where:{objectId_at:{objectId:id,at}}});
    expect(s).toMatchObject({decision:"blocked",values:{bytes:14300,requests:4},reference:{
      traffic:{values:{requests:2,bytes:300,sources:1,actors:1},logs:3,trusted:1,risk:1,incomplete:1},
      windows:6,strict:{windows:0},metrics:{requests:{median:2,n:6},bytes:{median:300}}}});
    expect(s.reference).not.toHaveProperty("metrics.sensitive");
    const peer=await prisma.baselineSample.findFirstOrThrow({where:{at,object:{agentId,kind:"ip"}}});
    expect(peer.reference).toMatchObject({traffic:{values:{requests:1,bytes:200}}});
    await prisma.baselineRecheck.create({data:{agentId,at:new Date(start+2*step),scope:"api"}});
    await prisma.apiVisit.create({data:{...base,id:randomUUID(),occurredAt:new Date(+at+step)}});
    await prisma.$transaction(tx=>analyzeBaselineWindow(tx,+at+step));
    const next=await prisma.baselineSample.findFirstOrThrow({where:{objectId:id,at:new Date(+at+step)}});
    expect(next.reference).toMatchObject({windows:6});
  }finally{
    await prisma.baselineRecheck.deleteMany({where:{agentId}});
    await prisma.baselineObject.deleteMany({where:{agentId}});
    await prisma.asset.delete({where:{id:asset.id}});
    await prisma.businessSystem.delete({where:{id:businessId}});
    await prisma.agentNode.delete({where:{id:agentId}});
  }
},30000);
