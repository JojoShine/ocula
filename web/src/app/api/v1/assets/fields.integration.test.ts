import { randomUUID } from "node:crypto";
import { expect, it } from "vitest";
import prisma from "@/lib/prisma";
import { createSessionToken, getAdminCredentials, SESSION_COOKIE_NAME } from "@/lib/auth";
import { IngestEventSchema } from "@/lib/protocol";
import { ingestEvents } from "@/lib/ingest";
import { GET, POST } from "./fields/route";
import { GET as quality } from "../businesses/quality/route";
import { PATCH as triage } from "../facts/[id]/route";
import { GET as assets } from "./route";

it.runIf(process.env.OCULA_TEST_UNIFIED==="1")("reviews a physical field once, preserves peer evidence and scopes business samples",async()=>{
  const db=new URL(process.env.DATABASE_URL!);
  expect([db.hostname,db.pathname]).toEqual(["127.0.0.1","/unified"]);
  const host=randomUUID()+".example.test";
  const asset=await prisma.asset.create({data:{host}});
  const business=await prisma.businessSystem.create({data:{name:host,rules:[{host}],unit:"",owner:"",environment:"生产",importance:"一般"}});
  const agent=await prisma.agentNode.create({data:{name:host,tokenHash:randomUUID(),tokenPrefix:"test",mode:"unified"}});
  const cookie=SESSION_COOKIE_NAME+"="+createSessionToken(getAdminCredentials().username);
  const req=(s:string,body?:unknown)=>new Request("http://localhost/api/v1/"+s,{headers:{cookie,"content-type":"application/json"},
    ...(body?{method:"POST",body:JSON.stringify(body)}:{})});
  const list=async()=> (await GET(req("assets/fields?assetId="+asset.id))).json();
  const send=async(port:number,path:string,ms:number)=>{
    const event=IngestEventSchema.parse({host:host+":"+port,method:"GET",rawPath:"/orders",normalizedPath:"/orders",statusCode:200,
      occurredAt:new Date(Date.now()-ms).toISOString(),responseBytes:30,sourceIp:"192.0.2.2",authType:"none",
      maskedRequest:{headerKeys:["Sec-Fetch-Site","Sec-Fetch-Mode","User-Agent"]},
      findings:[{dataType:"cn_phone",direction:"response_body",jsonPath:path,level:"L3",matchedCount:1,maskedSample:"***"}]});
    await ingestEvents([event],{agentId:agent.id,unifiedSource:"network"});
  };
  try{
    expect((await GET(new Request("http://localhost/"))).status).not.toBe(200);
    await send(80,"$.phone",9000);
    await send(81,"$.phone",8000);
    await send(81,"$raw",7000);
    const initial=await list();
    expect(initial.counts).toContainEqual(expect.objectContaining({state:"pending",physical:1}));
    const f=initial.items.find((i:{endpoint:{observedPort:number}})=>i.endpoint.observedPort===80);
    const mark=(assetId:string)=>POST(req("assets/fields",{assetId,fields:[{id:f.id,revision:0}],state:"excluded",reason:"synthetic"}));
    expect((await mark(randomUUID())).status).toBe(409);
    expect((await mark(asset.id)).status).toBe(200);
    expect((await mark(asset.id)).status).toBe(409);
    await send(80,"$.phone",5000);
    const result=await list();
    expect(result.counts).toContainEqual(expect.objectContaining({state:"active",physical:1}));
    expect(result.items).toContainEqual(expect.objectContaining({id:f.id,reviewState:"excluded",hitCount:2}));
    const page=await (await assets(req("assets?view=resources&sensitive=1&assetId="+asset.id))).json();
    expect(page.pagination.total).toBe(1);
    await prisma.apiVisit.updateMany({where:{endpointId:f.endpointId},data:{observedBy:["network","log:test"]}});
    const q=await (await quality(req("businesses/quality?id="+business.id))).json();
    expect(q.counts).toMatchObject({total:4,both:2,logs:2,network:4,user:4,ua:4,normal:0});
    expect(q.known).toBe(2);
    expect(q.expected).toEqual([]);
    expect(await prisma.auditLog.count({where:{targetId:f.id}})).toBe(1);

    const active=await prisma.sensitiveField.findFirstOrThrow({where:{endpoint:{assetId:asset.id},reviewState:"active"}});
    const risk=await prisma.riskFact.findFirstOrThrow({where:{endpointId:active.endpointId,
      evidences:{some:{matchedPaths:{has:active.jsonPath}}}}});
    const update=(id:string,body:object)=>triage(new Request("http://localhost/api/v1/facts/"+id,
      {method:"PATCH",headers:{cookie,"content-type":"application/json"},body:JSON.stringify(body)}),{params:Promise.resolve({id})});
    const correction={correction:{id:active.id,revision:active.reviewRevision},resolutionNote:"invalid identifier"};
    expect((await update(risk.id,{...correction,addWhitelist:true})).status).toBe(400);
    expect((await update(risk.id,correction)).status).toBe(200);
    expect(await prisma.sensitiveField.findUnique({where:{id:active.id}})).toMatchObject({reviewState:"excluded"});
    expect(await prisma.ingestWhitelist.count({where:{endpointId:active.endpointId}})).toBe(0);
    const other=await prisma.riskFact.findFirstOrThrow({where:{endpointId:active.endpointId,id:{not:risk.id}}});
    expect((await update(other.id,{status:"false_positive",legalAccess:true,resolutionNote:"approved"})).status).toBe(200);
    expect(await prisma.sensitiveField.findUnique({where:{id:active.id}})).toMatchObject({reviewState:"excluded",reviewRevision:1});
    const sample=IngestEventSchema.parse({host:host+":80",method:"GET",rawPath:"/orders",normalizedPath:"/orders",statusCode:200,
      occurredAt:new Date(Date.now()-700).toISOString(),responseBytes:22,sourceIp:"203.0.113.1",authType:"none",
      quality:{peerIp:"192.0.2.4",forwarded:["203.0.113.1"],family:"browser"}});
    await ingestEvents([sample],{agentId:agent.id,unifiedSource:"network"});
    expect(await prisma.apiVisit.findFirst({where:{agentId:agent.id,bytes:22}})).toMatchObject({
      ip:"192.0.2.4",peerIp:"192.0.2.4",sourceBasis:"peer",learnable:true,trafficClass:"user",uaSeen:true,identitySeen:false});
    await prisma.auditLog.deleteMany({where:{targetId:{in:[risk.id,other.id]}}});
  }finally{
    const fields=await prisma.sensitiveField.findMany({where:{endpoint:{assetId:asset.id}},select:{id:true}});
    await prisma.auditLog.deleteMany({where:{targetId:{in:fields.map(f=>f.id)}}});
    await prisma.asset.delete({where:{id:asset.id}});
    await prisma.businessSystem.delete({where:{id:business.id}});
    await prisma.agentNode.delete({where:{id:agent.id}});
  }
},20000);
