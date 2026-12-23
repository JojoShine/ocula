import { randomUUID } from "node:crypto";
import { expect,it,vi } from "vitest";
import prisma from "../prisma";
import * as collector from "../baseline-collect";
import { analyzeBaselineWindow,runBaselines } from "../baseline-engine";
import { step } from "../baseline-rules";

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
