import { randomUUID } from "node:crypto";
import { expect,it } from "vitest";
import prisma from "@/lib/prisma";
import { createSessionToken,getAdminCredentials,SESSION_COOKIE_NAME } from "@/lib/auth";
import { analyzeObservations } from "@/lib/observation-analysis";
import { GET,PATCH } from "./route";

it.runIf(process.env.OCULA_TEST_UNIFIED==="1")("records time links, enforces authorization, handles review and class corrections",async()=>{
  const db=new URL(process.env.DATABASE_URL!);
  expect(db.hostname).toBe("127.0.0.1");expect(db.pathname).toBe("/unified");
  const now=Date.now(),uid=randomUUID(),actor="act_0123456789abcdefabcd";
  const agent=await prisma.agentNode.create({data:{name:uid,mode:"unified",tokenHash:uid,tokenPrefix:"test"}});
  const agentId=agent.id;
  const asset=await prisma.asset.create({data:{host:uid+".example.test"}});
  for(let i=0;i<3;i++){
    const e=await prisma.apiEndpoint.create({data:{assetId:asset.id,method:"GET",normalizedPath:"/api/"+i}});
    await prisma.apiVisit.create({data:{id:randomUUID(),agentId,endpointId:e.id,actor,fingerprint:uid,identitySeen:true,httpStatus:200,
      trafficClass:"user",predicted:"user",clientType:"mini",classReason:"test",occurredAt:new Date(now-120000),bytes:500,
      sensitive:10,hashes:Array.from({length:10},(_,j)=>i+"-"+j),incomplete:false,anonymous:false,resumed:false,alerts:[]}});
  }
  const at=new Date(now-20000);
  await prisma.egressSample.create({data:{agentId,batchId:uid,subject:"TCP / 192.0.2.1 / 8600",protocol:"TCP",remote:"192.0.2.1",port:8600,localPort:50200,tx:80,rx:33,at,first:at,since:at,groups:1}});
  const cookie=SESSION_COOKIE_NAME+"="+createSessionToken(getAdminCredentials().username);
  const url="http://localhost/api/v1/observations?agent="+agentId;
  const get=async (view:string)=>(await GET(new Request(url+"&view="+view,{headers:{cookie}}))).json();
  const patch=(data:object)=>PATCH(new Request(url,{method:"PATCH",headers:{cookie,"content-type":"application/json"},body:JSON.stringify({...data,note:"verified"})}));
  expect((await GET(new Request(url))).status).toBe(401);
  await analyzeObservations(now);
  await analyzeObservations(now);
  const signals=await get("egress");
  expect(signals.total).toBe(1);
  const signal=signals.rows[0];
  expect(signal.codes).toContain("linked");
  expect(signal.evidence.related).toContain((await get("reading")).rows[0].id);
  expect((await get("profiles")).rows[0].total).toBe(30);
  expect((await get("peers")).rows[0].tx).toBe(80);
  expect((await patch({action:"review",id:signal.id,status:"allowed",days:7})).ok).toBe(true);
  expect((await get("allows")).total).toBe(1);
  expect((await patch({action:"revoke",agentId,subject:signal.subject})).ok).toBe(true);
  const {endpointId,clientType}=(await get("traffic")).rows[0];
  expect((await patch({action:"correct",agentId,endpointId,clientType,category:"automation"})).ok).toBe(true);
  expect((await get("traffic&category=automation")).total).toBe(1);
  expect((await patch({action:"correct",agentId,endpointId,clientType,category:null})).ok).toBe(true);
  expect((await get("traffic&category=automation")).total).toBe(0);
},20000);
