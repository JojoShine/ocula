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
