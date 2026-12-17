import {randomUUID} from "node:crypto";
import {it,expect} from "vitest";
import {createSessionToken,getAdminCredentials,SESSION_COOKIE_NAME} from "@/lib/auth";
import {ingestEvents} from "@/lib/ingest";
import {IngestEventSchema} from "@/lib/protocol";
import prisma from "@/lib/prisma";
import {GET} from "./route";
import {POST,GET as catalog} from "../route";

it.runIf(process.env.OCULA_TEST_UNIFIED==="1")("evaluates live observations, deduplicates alerts and keeps external metadata advisory",async()=>{
  const url=new URL(process.env.DATABASE_URL!);
  expect([url.hostname,url.pathname]).toEqual(["127.0.0.1","/unified"]);
  const cookie=SESSION_COOKIE_NAME+"="+createSessionToken(getAdminCredentials().username);
  const source=randomUUID(),host=source+".example.test",agentId=randomUUID(),now=Date.now();
  const api="http://localhost/api/v1/knowledge";
  const read=async()=>(await GET(new Request(api+"/passive?source="+source,{headers:{cookie}}))).json();
  const code="BEHAVIOR_PAGED",asset=await prisma.asset.create({data:{host,serviceName:"Example@1.2.3",status:"registered"}});
  try{
    expect((await GET(new Request(api))).status).toBe(401);
    await prisma.agentNode.create({data:{id:agentId,name:source,tokenHash:randomUUID(),tokenPrefix:"test",mode:"unified",
      logDiscovery:{at:now,services:[{service:"java"}],candidates:[],changes:[]}}});
    const event=(i:number,extra:object={})=>IngestEventSchema.parse({host,method:"GET",normalizedPath:"/records",rawPath:"/records",
      statusCode:200,occurredAt:new Date(now-60000+i*1000).toISOString(),authType:"bearer",actorHash:"act_01234567890123456789",
      trafficFingerprint:i.toString(16).padStart(32,"0"),responseContentType:"application/json",
      responseValueHashes:Array.from({length:6},(_,k)=>(i*6+k).toString(16).padStart(32,"0")),
      findings:[{direction:"response_body",jsonPath:"$.list[*].phone",dataType:"cn_phone",level:"L3",matchedCount:6}],...extra});
    const options={agentId,unifiedSource:"network",liveTraffic:true};
    const fact=()=>prisma.riskFact.findFirst({where:{assetId:asset.id,rule:{code}},include:{evidences:true}});
    await ingestEvents([event(0,{authType:"none"}),event(1,{responseValuesIncomplete:true}),event(2,{statusCode:401}),
      event(3),event(4),event(5),event(6),event(6)],options);
    expect(await fact()).toBeNull();
    await ingestEvents([event(7),event(8)],options);
    const found=await fact();
    expect(found).toMatchObject({status:"observing",severity:"low",evidences:[{matchedCount:30}]});
    const pack={format:"ocula.knowledge.v1",source,sourceVersion:"1",entries:[
      {name:"数据泄露参考",id:"reading",severity:"critical"},
      {name:"测试条件",id:"check",severity:"critical",product:"Example",passive:{ruleCode:code,minEvidence:1,versions:["1.2.3"]}},
    ]};
    const res=await POST(new Request(api,{method:"POST",headers:{cookie,"content-type":"application/json"},body:JSON.stringify({action:"import",parent:0,pack})}));
    expect(res.status).toBe(200);
    const result=await read();
    expect(result.inventory).toEqual(expect.arrayContaining([expect.objectContaining({scope:source,product:"Java",version:null})]));
    expect(result.rows).toContainEqual(expect.objectContaining({id:found!.id,matches:1,references:2,stage:"watch"}));
    expect(JSON.stringify(result)).not.toContain("act_01234567890123456789");
    const direct=await(await catalog(new Request(api+"?source="+source+"&related=1",{headers:{cookie}}))).json();
    expect(direct.rows).toMatchObject([{id:"check",hints:[{factId:found!.id}]}]);
    expect(await fact()).toMatchObject({status:"observing",severity:"low"});
    for(const status of ["fixed","accepted","false_positive"]){
      await prisma.riskFact.update({where:{id:found!.id},data:{status}});
      expect((await read()).rows).not.toContainEqual(expect.objectContaining({id:found!.id}));
    }
  }finally{
    const editions=await prisma.knowledgeEdition.findMany({where:{source},select:{id:true}});
    await prisma.auditLog.deleteMany({where:{targetType:"knowledge",targetId:{in:editions.map(v=>String(v.id))}}});
    await prisma.knowledgeEdition.deleteMany({where:{source}});
    const endpoints=await prisma.apiEndpoint.findMany({where:{assetId:asset.id},select:{id:true}});
    const ids=[asset.id,...endpoints.map(e=>e.id)];
    await prisma.graphEdge.deleteMany({where:{OR:[{fromId:{in:ids}},{toId:{in:ids}}]}});
    await prisma.asset.delete({where:{id:asset.id}});
    await prisma.agentNode.deleteMany({where:{id:agentId}});
  }
},20000);
