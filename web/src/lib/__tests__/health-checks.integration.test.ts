import { randomUUID } from "node:crypto";
import { expect,it } from "vitest";
import prisma from "../prisma";
import { classifyHealthChecks } from "../health-checks";
import { analyzeBaselineWindow } from "../baseline-engine";

it.runIf(process.env.OCULA_TEST_UNIFIED==="1")("matches only unique checks, protects manual classifications and replays affected windows",async()=>{
  const db=new URL(process.env.DATABASE_URL!);
  expect([db.hostname,db.pathname]).toEqual(["127.0.0.1","/unified"]);
  const uid=randomUUID(),host=uid+".test",start=Date.parse("2026-12-19T10:00:00+08:00");
  const agentId=(await prisma.agentNode.create({data:{name:uid,mode:"unified",tokenHash:uid,tokenPrefix:"test"}})).id;
  const asset=await prisma.asset.create({data:{host}});
  const path="/app/login";
  const monitor=await prisma.serviceMonitor.create({data:{name:uid,host,path,port:443,kind:"https",ifIndex:0}});
  const visit={agentId,clientType:"absent",uaSeen:false,identitySeen:false,httpStatus:200,trafficClass:"unknown",
    classConfidence:"low",classReason:"客户端与调用关系不足",learningIssue:"clear",bytes:20,sensitive:0,hashes:[],
    incomplete:false,anonymous:false,resumed:false,alerts:[],fingerprint:uid};
  const ep=async(normalizedPath:string,observedPort=0)=>(await prisma.apiEndpoint.create({data:{assetId:asset.id,normalizedPath,observedPort,method:"GET"}})).id;
  const endpointId=await ep(path),other=await ep(path,8080),probe=await ep("/demo/healthz"),manual=await ep("/other/healthz");
  const time=(i:number)=>new Date(start+60000*i);
  await prisma.serviceCheck.createMany({data:[0,1,2,3].map(i=>({monitorId:monitor.id,at:time(i),metrics:{status:200},ok:true,ms:20,message:"HTTP 200"}))});
  await prisma.trafficOverride.create({data:{agentId,endpointId:manual,clientType:"absent",category:"unknown",note:"manual"}});
  const entries=[{}, {}, {}, {httpStatus:204},{identitySeen:true},{},{endpointId:other},{endpointId:probe},{endpointId:manual},{endpointId:probe,learningIssue:"signal"}];
  const rows=entries.map((v,i)=>({...visit,id:randomUUID(),endpointId,occurredAt:time([0,1,1,2,3,4,0,1,2,4][i]),...v}));
  await prisma.apiVisit.createMany({data:rows});
  await prisma.$transaction(tx=>analyzeBaselineWindow(tx,start));
  const rerun=()=>prisma.$transaction(tx=>classifyHealthChecks(tx,time(0),time(5)));
  expect(await rerun()).toEqual([{changed:2,matched:1,queued:1}]);
  expect(await rerun()).toEqual([{changed:0,matched:0,queued:0}]);
  const result=await prisma.apiVisit.findMany({where:{agentId}});
  const classes=rows.map(r=>result.find(v=>v.id===r.id)!);
  expect(classes.filter(v=>v.trafficClass==="health").map(v=>v.id)).toEqual([rows[0].id,rows[7].id]);
  expect(classes[0].classReason).toContain("Ocula");
  expect(classes[7].classConfidence).toBe("medium");
  expect(await prisma.baselineRecheck.count({where:{agentId,scope:"api"}})).toBe(1);
  await prisma.$transaction(tx=>analyzeBaselineWindow(tx,start,{agentId,scope:"api"}));
  expect(await prisma.baselineSample.findFirst({where:{object:{agentId,subject:endpointId,cohort:"health"}}}))
    .toMatchObject({decision:"ready",values:{requests:1},reference:{classification:[expect.stringContaining("Ocula")]}});
  expect(await prisma.baselineSample.findFirst({where:{object:{agentId,subject:endpointId,cohort:"unknown"}}}))
    .toMatchObject({decision:"blocked",reference:{classification:["未采集到客户端标识，缺少可匹配的调用特征"]}});
});
