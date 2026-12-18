import { expect,it } from "vitest";
import { randomUUID } from "node:crypto";
import { createSessionToken,getAdminCredentials,SESSION_COOKIE_NAME } from "@/lib/auth";
import { analyzeObservations } from "@/lib/observation-analysis";
import prisma from "@/lib/prisma";
import { POST } from "./route";
import { POST as escalate } from "../incident/route";
import { GET } from "../route";

it.runIf(process.env.OCULA_TEST_UNIFIED==="1")("previews, scopes, reverts and escalates without erasing raw traffic",async()=>{
  const db=new URL(process.env.DATABASE_URL!);
  expect(db.hostname).toBe("127.0.0.1");expect(db.pathname).toBe("/unified");
  const uid=randomUUID(),now=Date.now(),at=new Date(now-20000);
  const a=await prisma.agentNode.create({data:{name:uid,mode:"unified",tokenHash:uid,tokenPrefix:"test"}});
  const agentId=a.id;
  const b=await prisma.businessSystem.create({data:{name:uid,owner:"",importance:"normal",unit:"",environment:"prod",rules:[]}});
  const asset=await prisma.asset.create({data:{host:uid+".example.test"}});
  const e=await prisma.apiEndpoint.create({data:{assetId:asset.id,method:"GET",normalizedPath:"/orders/list"}});
  for(const ip of ["192.0.2.2","198.51.100.3"])await prisma.apiVisit.create({data:{id:randomUUID(),agentId,endpointId:e.id,
    ip,sourceBasis:"peer",fingerprint:uid,classReason:"test",occurredAt:at,bytes:300,sensitive:0,hashes:[],
    incomplete:false,anonymous:false,resumed:false,alerts:[]}});
  const url="http://localhost/api/v1/observations?agent="+agentId;
  const cookie=SESSION_COOKIE_NAME+"="+createSessionToken(getAdminCredentials().username);
  const get=async(view:string)=>(await GET(new Request(url+"&view="+view,{headers:{cookie}}))).json();
  const post=(data:object)=>new Request(url,{method:"POST",headers:{cookie,"content-type":"application/json"},body:JSON.stringify(data)});
  const spec={scope:"caller",endpoint:e.id,values:["192.0.2.0/24"],name:"internal",tags:["one","two"],zone:"auto",trust:"known",category:"internal",note:"test"};
  const edit={agentId,spec,days:0,history:true,revision:0};
  expect((await POST(new Request(url))).status).toBe(401);
  expect((await POST(post({action:"save",edit}))).status).toBe(409);
  expect((await POST(post({action:"preview",edit:{...edit,spec:{...spec,values:["0.0.0.0/0"]}}}))).status).toBe(400);
  const preview=await (await POST(post({action:"preview",edit}))).json();
  expect(preview.count).toBe(1);
  const {id}=await (await POST(post({action:"save",edit,token:preview.token}))).json();
  expect((await get("traffic&category=internal")).total).toBe(1);
  expect((await get("suggest")).total).toBe(1);
  expect((await POST(post({action:"disable",id,revision:1}))).ok).toBe(true);
  expect((await POST(post({action:"enable",id,revision:1}))).status).toBe(409);
  expect((await get("traffic&category=internal")).total).toBe(0);
  expect((await get("quality")).rows).toHaveLength(1);
  const remote="192.0.2.33";
  await prisma.egressSample.create({data:{agentId,batchId:uid,subject:"TCP / "+remote+" / 8600",protocol:"TCP",remote,
    port:8600,localPort:50200,tx:80,rx:33,at,first:at,since:at,groups:1}});
  const net={agentId,days:7,history:true,revision:0,spec:{scope:"service",protocol:"TCP",port:8600,values:[remote],name:"demo",tags:[],zone:"auto",trust:"known",note:"test"}};
  const p=await (await POST(post({action:"preview",edit:net}))).json();
  expect(p.count).toBe(1);
  expect((await POST(post({action:"save",edit:net,token:p.token}))).ok).toBe(true);
  expect((await get("links")).rows[0].mark.name).toBe("demo");
  await analyzeObservations(now);
  const r=(await get("egress")).rows[0];
  const command={id:r.id,businessId:b.id,lastAt:r.lastAt,note:"test"};
  const item=await (await escalate(post(command))).json();
  expect(item.id).toBeTruthy();
  expect((await (await escalate(post(command))).json()).id).toBe(item.id);
  await analyzeObservations(now);
  expect((await get("egress")).total).toBe(1);
  expect((await get("egress")).rows[0].incidentId).toBe(item.id);
},20000);
