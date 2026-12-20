import { randomUUID } from "node:crypto";
import { expect, it } from "vitest";
import { createSessionToken,getAdminCredentials,SESSION_COOKIE_NAME } from "@/lib/auth";
import { approval,reportingOptions } from "@/lib/agent-reporting";
import { desiredPolicy } from "@/lib/agent-policy";
import prisma from "@/lib/prisma";
import { POST as create } from "../../agents/route";
import { POST as heartbeat } from "../../agents/heartbeat/route";
import { POST as ingest } from "../../ingest/batch/route";
import { GET, POST } from "./route";

it.runIf(process.env.OCULA_TEST_UNIFIED==="1")("isolates route metadata from explicit packet approval",async()=>{
  const db=new URL(process.env.DATABASE_URL!);
  expect([db.hostname,db.pathname]).toEqual(["127.0.0.1","/unified"]);
  const cookie=SESSION_COOKIE_NAME+"="+createSessionToken(getAdminCredentials().username);
  const post=(data:object,token?:string)=>new Request("http://localhost/api/v1/",{
    method:"POST",headers:{"content-type":"application/json",...(token?{authorization:"Bearer "+token}:{cookie})},
    body:JSON.stringify(data),
  });
  const host=randomUUID()+".example.test",mode="unified";
  const {agent,token}=await (await create(post({mode,name:host}))).json();
  const business=await prisma.businessSystem.create({data:{name:host,owner:"",unit:"",environment:"测试",importance:"一般",rules:[{host,path:"/shop"}]}});
  const businessId=business.id;
  const {fingerprint}=approval(reportingOptions([business]),[businessId])!;
  const applied={...desiredPolicy(null),network:true};
  const reporting={packets:true,passive:false,businessIds:[businessId],revision:randomUUID(),fingerprint};
  await prisma.agentNode.update({where:{id:agent.id},data:{collectionPolicy:{...applied,reporting},
    statsJson:{modules:{ports:"6002,3001",networkState:"running",captured:1,iface:"lo",applied}}}});
  const route={action:"create",host,businessId,agentId:agent.id,port:6002,backendPrefix:"/api",publicPrefix:"/shop/api"};
  const {id}=await (await POST(post(route))).json();
  expect(id).toBeTruthy();
  expect((await POST(post({...route,backendPrefix:"/api/nested"}))).status).toBe(409);
  const scopes=async()=>(await (await heartbeat(post({mode},token))).json()).reporting.proxyScopes;
  expect(await scopes()).toEqual([]);
  const send=async(capturePort:number,packetRouteId?:string)=>{
    const result=await ingest(post({mode,events:[{host,capturePort,method:"POST",statusCode:200,authType:"none",findings:[],
      occurredAt:new Date().toISOString(),rawPath:"/api/orders",normalizedPath:"/api/orders",trafficFingerprint:randomUUID().replaceAll("-",""),
      ...(packetRouteId && {packetRouteId,hasPacket:true,passwordCheck:"short"})}]},token));
    expect(result.status).toBe(200);
    return prisma.apiVisit.findFirst({where:{agentId:agent.id},orderBy:{occurredAt:"desc"},
      select:{backendPath:true,backendPort:true,passwordCheck:true,endpoint:{select:{normalizedPath:true}}}});
  };
  expect(await send(3001)).toMatchObject({backendPort:null,endpoint:{normalizedPath:"/api/orders"}});
  expect(await send(6002,id)).toMatchObject({backendPort:6002,backendPath:"/api/orders",passwordCheck:null,endpoint:{normalizedPath:"/shop/api/orders"}});
  const url="http://localhost/?businessId="+businessId;
  expect((await GET(new Request(url))).status).toBe(401);
  expect((await (await GET(new Request(url,{headers:{cookie}}))).json()).routes[0]).toMatchObject({hits:1,approved:false});
  const update=(action:string)=>POST(post({action,id,businessId}));
  expect((await update("approve")).status).toBe(200);
  expect(await scopes()).toMatchObject([{id}]);
  expect(await send(6002,id)).toMatchObject({passwordCheck:"short"});
  expect((await update("revoke")).status).toBe(200);
  expect(await scopes()).toEqual([]);
  expect(await send(6002,id)).toMatchObject({passwordCheck:null});
  expect((await update("remove")).status).toBe(200);
  expect(await send(6002,id)).toMatchObject({backendPort:null,passwordCheck:null,endpoint:{normalizedPath:"/api/orders"}});
});

it.runIf(process.env.OCULA_TEST_UNIFIED==="1")("applies only confirmed candidate changes and keeps reporting independent",async()=>{
  const db=new URL(process.env.DATABASE_URL!);
  expect([db.hostname,db.pathname]).toEqual(["127.0.0.1","/unified"]);
  const cookie=SESSION_COOKIE_NAME+"="+createSessionToken(getAdminCredentials().username);
  const post=(data:object,token?:string)=>new Request("http://localhost/api/v1/",{
    method:"POST",headers:{"content-type":"application/json",...(token?{authorization:"Bearer "+token}:{cookie})},
    body:JSON.stringify(data),
  });
  const host=randomUUID()+".example.test",mode="unified";
  const {agent,token}=await (await create(post({mode,name:host}))).json();
  const business=await prisma.businessSystem.create({data:{name:host,owner:"",unit:"",environment:"测试",importance:"一般",rules:[{host,path:"/shop"}]}});
  const businessId=business.id;
  const applied={...desiredPolicy(null),network:true};
  const reporting={packets:true,passive:false,businessIds:[businessId],revision:randomUUID(),fingerprint:approval(reportingOptions([business]),[businessId])!.fingerprint};
  await prisma.agentNode.update({where:{id:agent.id},data:{collectionPolicy:{...applied,reporting}}});
  const beat=async(active:number[])=>(await heartbeat(post({mode,stats:{modules:{ports:"6002",networkState:"running",captured:1,iface:"lo",applied,
    portInventory:{active,candidates:[6002,3188],auto:false}}}},token))).json();
  await beat([6002]);
  const route={action:"create",host,businessId,agentId:agent.id,port:3188,backendPrefix:"/api",publicPrefix:"/shop/api"};
  const read=async()=>(await GET(new Request("http://localhost/?businessId="+businessId,{headers:{cookie}}))).json();
  expect((await read()).agents.find((a:{id:string})=>a.id===agent.id).candidates).toContain(3188);
  expect((await POST(post(route))).status).toBe(400);
  expect((await POST(post({...route,port:22,enablePort:true}))).status).toBe(409);
  expect((await POST(post({...route,enablePort:true}))).status).toBe(200);
  expect((await read()).routes[0]).toMatchObject({active:false,pending:true,approved:false});
  expect((await beat([6002])).policy.portRules).toEqual({"3188":true});
  await beat([3188,6002]);
  expect((await read()).routes[0]).toMatchObject({active:true,pending:false,approved:false,samples:0,checks:0});
  const {PATCH}=await import("../../agents/[id]/ports/route");
  const ctx={params:Promise.resolve({id:agent.id})};
  expect((await PATCH(post({port:3188,enabled:false}),ctx)).status).toBe(200);
  expect((await beat([3188,6002])).policy.portRules["3188"]).toBe(false);
  await beat([6002]);
  expect((await read()).routes[0]).toMatchObject({active:false,pending:false});
  expect((await prisma.agentNode.findUniqueOrThrow({where:{id:agent.id}})).collectionPolicy).toMatchObject({reporting});
});
