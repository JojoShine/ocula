import {randomUUID} from "node:crypto";
import {expect,it} from "vitest";
import {createSessionToken,getAdminCredentials,SESSION_COOKIE_NAME} from "@/lib/auth";
import {hostSnapshot} from "@/lib/host-metrics";
import prisma from "@/lib/prisma";
import {POST as create} from "./route";
import {PATCH as configure} from "./[id]/route";
import {POST as probe,PATCH as confirm} from "./log-sources/route";
import {POST as heartbeat} from "./heartbeat/route";
import {POST as ingest} from "../ingest/batch/route";

it.runIf(process.env.OCULA_TEST_UNIFIED==="1")("records Windows samples, gates event headers and acknowledges IIS batches once",async()=>{
  const db=new URL(process.env.DATABASE_URL!);
  expect([db.hostname,db.pathname]).toEqual(["127.0.0.1","/unified"]);
  const cookie=SESSION_COOKIE_NAME+"="+createSessionToken(getAdminCredentials().username);
  const request=(data:object,token?:string)=>new Request("http://localhost/api/v1/",{
    method:"POST",headers:{"content-type":"application/json",...(token?{authorization:"Bearer "+token}:{cookie})},body:JSON.stringify(data),
  });
  const mode="unified",name=randomUUID()+".example.test";
  const {agent,token}=await (await create(request({name,mode}))).json();
  const agentId=agent.id;
  const path="/iis/site1";
  const host={osId:"windows",interface:"Ethernet",disk:"C:",mounts:[{path:"D:",total:200,used:80,available:120}],
    values:{cpuPct:10,processes:95},windowsEvents:{systemErrors:null,applicationErrors:{count:0},failedLogons:{count:2,
      recent:[{provider:"Example",id:4625,at:new Date().toISOString()}]}}};
  const pulse=(logSourceResult?:object)=>heartbeat(request({mode,version:"win-0.1.0",logSourceResult,
    stats:{platform:"windows",logSources:true,smartLogs:true,host}},token));
  const stored=async()=>hostSnapshot((await prisma.agentNode.findUniqueOrThrow({where:{id:agentId}})).statsJson as Record<string,unknown>);
  const first=await (await pulse()).json();
  expect((await stored())?.windowsEvents).toBeUndefined();
  expect((await configure(request({...first.policy,security:true}),{params:Promise.resolve({id:agentId})})).status).toBe(200);
  const verification={status:"verified",sampledLines:1,matchedLines:1,format:"iis"};
  expect((await pulse({id:first.logSourceProbe.id,action:"discover",services:[{service:"iis"}],candidates:[
    {path,service:"iis",source:"application_config",modifiedAt:new Date().toISOString(),verification}]})).status).toBe(200);
  const {requestId}=await (await probe(request({agentId,action:"verify",path,source:{host:name,startAtEnd:true}}))).json();
  expect((await pulse({id:requestId,action:"verify",verification})).status).toBe(200);
  expect((await confirm(request({agentId,action:"add",requestId}))).status).toBe(200);
  expect((await (await pulse()).json()).logCollections).toMatchObject([{path,host:name}]);
  expect(await stored()).toMatchObject(host);
  expect(await prisma.hostSample.count({where:{agentId}})).toBeGreaterThan(0);
  const batch={mode,agentVersion:"win-0.1.0",logBatch:{streamId:"a".repeat(32),sequence:1},events:[{
    host:name,occurredAt:new Date().toISOString(),rawPath:"/orders/{id}",normalizedPath:"/orders/{id}",statusCode:200,
    method:"GET",authType:"none",quality:{family:"absent",peerIp:"192.0.2.1"}}]};
  for(let n=0;n<2;n++)expect(await (await ingest(request(batch,token))).json()).toMatchObject({ok:true,accepted:1,logBatch:batch.logBatch});
  expect(await prisma.apiVisit.count({where:{agentId}})).toBe(1);
});

it.runIf(process.env.OCULA_TEST_UNIFIED==="1")("isolates old Windows clients, receives inventory, and opens and resolves Windows alerts",async()=>{
  const db=new URL(process.env.DATABASE_URL!);
  expect([db.hostname,db.pathname]).toEqual(["127.0.0.1","/unified"]);
  const cookie=SESSION_COOKIE_NAME+"="+createSessionToken(getAdminCredentials().username);
  const request=(data:object,token?:string)=>new Request("http://localhost/api/v1/",{
    method:"POST",headers:{"content-type":"application/json",...(token?{authorization:"Bearer "+token}:{cookie})},body:JSON.stringify(data),
  });
  const mode="unified",name=randomUUID()+".example.test";
  const {agent,token}=await (await create(request({name,mode}))).json();
  const where={id:agent.id};
  const pulse=(modern:boolean,count:number)=>heartbeat(request({mode,version:modern?"win-0.6.0":"win-0.2.0",
    stats:{platform:"windows",...(modern?{inventoryCapable:true,intelEnabled:true,flowActive:false}:{}),
      softwareAudit:{auditedAt:new Date().toISOString(),windowsKB:["KB1234567"]},
      host:{osId:"windows",interface:"Ethernet",disk:"C:",values:{tcp:2},
        intel:{at:Date.now(),scanned:0,skipped:0,errors:0,yara:false,files:[]},
        windowsInventory:{tcpReadable:true,listening:1,established:2,top:[{pid:8,name:"w3wp.exe",command:"private"}]},
        windowsEvents:{systemErrors:null,applicationErrors:null,failedLogons:{count},defender:{count},auditCleared:{count}}}}},token));
  const state=async()=>hostSnapshot((await prisma.agentNode.findUniqueOrThrow({where})).statsJson as Record<string,unknown>);
  const policy={host:true,security:true,logs:false,discovery:false,network:true,windowsInventory:true};
  const save=()=>configure(request(policy),{params:Promise.resolve(where)});
  expect((await pulse(false,0)).status).toBe(200);
  expect((await save()).status).toBe(409);
  expect((await pulse(true,10)).status).toBe(200);
  expect((await state())?.windowsInventory).toBeUndefined();
  const scans=()=>prisma.intelScan.count({where:{agentId:where.id}});
  expect((await configure(request({...policy,windowsInventory:false}),{params:Promise.resolve(where)})).status).toBe(200);
  expect((await pulse(true,0)).status).toBe(200);
  expect(await scans()).toBe(0);
  expect((await save()).status).toBe(200);
  expect(await (await pulse(true,10)).json()).toMatchObject({policy});
  expect((await state())?.windowsInventory?.top).toEqual([{pid:8,name:"w3wp.exe"}]);
  expect(await scans()).toBe(1);
  const alerts=()=>prisma.hostAlert.count({where:{agentId:where.id,resolvedAt:null}});
  expect(await alerts()).toBe(3);
  expect((await pulse(true,0)).status).toBe(200);
  expect(await alerts()).toBe(0);
});

it.runIf(process.env.OCULA_TEST_UNIFIED==="1"&&process.env.OCULA_TEST_WINDOWS_PACKAGE==="1")("delivers only the admin-approved and locally pinned ZIP to a matching Windows agent",async()=>{
  const db=new URL(process.env.DATABASE_URL!);
  expect([db.hostname,db.pathname]).toEqual(["127.0.0.1","/unified"]);
  const cookie=SESSION_COOKIE_NAME+"="+createSessionToken(getAdminCredentials().username);
  const url="https://localhost/ocula/api/v1/agents/windows-update";
  const admin=(body?:object)=>new Request(url,{method:body?"PATCH":"GET",headers:{cookie,"content-type":"application/json"},body:JSON.stringify(body)});
  const {GET,PATCH,POST}=await import("./windows-update/route");
  const {agent,token}=await (await create(admin({mode:"unified",name:randomUUID()+".example.test"}))).json();
  const {sha256}=await (await GET(admin())).json();
  expect(sha256).toMatch(/^[a-f0-9]{64}$/);
  const poll=(pin:string)=>POST(new Request(url,{method:"POST",headers:{authorization:"Bearer "+token,"x-ocula-sha256":pin}}));
  expect((await poll(sha256)).status).toBe(403);
  const send=(version:string)=>heartbeat(new Request(url,{method:"POST",headers:{authorization:"Bearer "+token,"content-type":"application/json"},
    body:JSON.stringify({mode:"unified",version,stats:{platform:"windows"}})}));
  await send("win-0.2.0");
  expect((await poll(sha256)).status).toBe(204);
  expect((await PATCH(admin({id:agent.id,sha256})) ).status).toBe(200);
  expect((await poll("0".repeat(64))).status).toBe(204);
  const response=await poll(sha256);
  expect(response.status).toBe(200);
  const {createHash}=await import("node:crypto");
  expect(createHash("sha256").update(new Uint8Array(await response.arrayBuffer())).digest("hex")).toBe(sha256);
  await send("win-0.6.1");
  expect((await poll(sha256)).status).toBe(204);
});
