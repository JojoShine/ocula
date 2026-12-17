import { randomUUID } from "node:crypto";
import { expect,it } from "vitest";
import { createSessionToken,getAdminCredentials,SESSION_COOKIE_NAME } from "@/lib/auth";
import prisma from "@/lib/prisma";
import { GET,POST } from "./route";
import { GET as factDetail } from "../facts/[id]/route";
import { POST as report } from "../facts/[id]/report/route";
import { factKnowledge } from "@/lib/knowledge";

it.runIf(process.env.OCULA_TEST_UNIFIED==="1")("imports, links existing passive evidence without promotion, preserves the selected edition in reports and rolls back",async()=>{
  const url=new URL(process.env.DATABASE_URL!);
  expect([url.hostname,url.pathname]).toEqual(["127.0.0.1","/unified"]);
  const cookie=SESSION_COOKIE_NAME+"="+createSessionToken(getAdminCredentials().username);
  const api="http://localhost/api/v1/knowledge";
  const post=(body:object)=>POST(new Request(api,{method:"POST",headers:{cookie,"content-type":"application/json"},body:JSON.stringify(body)}));
  const source=randomUUID(),id=randomUUID(),cveId="CVE-2025-12345";
  const list=async()=>(await GET(new Request(api+"?source="+source+"&related=1",{headers:{cookie}}))).json();
  const row={name:"示例组件",id:"EXAMPLE",severity:"high",cve:[cveId],affected:"旧版本",remediation:"请核对修复版本"};
  const pack={format:"ocula.knowledge.v1",source,sourceVersion:"1",entries:[row]};
  const asset=await prisma.asset.create({data:{host:source+".example.test",tags:[cveId]}});
  const rule=await prisma.riskRule.create({data:{name:"测试",code:source,cveId,category:"test",description:"test",severity:"low",remediation:"更新"}});
  try{
    expect((await GET(new Request(api))).status).toBe(401);
    expect((await POST(new Request(api,{method:"POST"}))).status).toBe(401);
    const ep=await prisma.apiEndpoint.create({data:{assetId:asset.id,method:"GET",normalizedPath:"/example"}});
    await prisma.apiVisit.create({data:{id:randomUUID(),endpointId:ep.id,agentId:randomUUID(),occurredAt:new Date(Date.now()-5000),
      anonymous:false,resumed:false,incomplete:false,sensitive:0,bytes:0,hashes:[],alerts:[],fingerprint:randomUUID(),httpStatus:200}});
    await prisma.riskFact.create({data:{id,assetId:asset.id,endpointId:ep.id,ruleId:rule.id,title:"测试",severity:"low",
      evidences:{create:{httpStatus:200,authType:"none",occurredAt:new Date()}}}});
    expect((await post({action:"import",parent:0,pack:{...pack,rules:[]}})).status).toBe(400);
    expect(await(await post({action:"preview",pack})).json()).toMatchObject({added:1,parent:0});
    expect((await list()).history).toHaveLength(0);
    const first=await(await post({action:"import",parent:0,pack})).json();
    expect(first).toMatchObject({total:1,added:1});
    expect(await(await post({action:"import",parent:first.id,pack})).json()).toMatchObject({unchanged:true});
    const target={factId:id,cycle:0,editionId:first.id,entryId:row.id};
    const results=await list();
    expect(results.history).toHaveLength(1);
    expect(results.rows[0].hints).toEqual(expect.arrayContaining([expect.objectContaining({factId:id,status:"open"}),expect.objectContaining({reason:"资产标签 "+cveId,requests:1})]));
    expect((await post({action:"link",...target})).status).toBe(200);
    expect((await post({action:"unlink",...target})).status).toBe(200);
    expect((await post({action:"link",...target})).status).toBe(200);
    const updated={...pack,sourceVersion:"2",entries:[{...row,name:"新版示例"}]};
    expect((await post({action:"import",parent:0,pack:updated})).status).toBe(409);
    const second=await(await post({action:"import",parent:first.id,pack:updated})).json();
    expect(second.updated).toBe(1);
    expect(await factKnowledge(prisma,id,0)).toMatchObject({version:"1",entry:row});
    const detail=await factDetail(new Request(api+"?masked=1",{headers:{cookie}}),{params:Promise.resolve({id})});
    expect((await detail.json()).fact.knowledge).toMatchObject({version:"1",entry:row});
    const pdf=()=>report(new Request(api,{method:"POST",headers:{cookie}}),{params:Promise.resolve({id})});
    expect((await pdf()).status).toBe(409);
    expect(await prisma.riskFact.findUnique({where:{id}})).toMatchObject({status:"open",severity:"low"});
    await prisma.riskFact.update({where:{id},data:{status:"confirmed"}});
    const response=await pdf();
    expect(response.status).toBe(200);
    expect(Buffer.from(await response.arrayBuffer()).subarray(0,5).toString()).toBe("%PDF-");
    const audit=await prisma.auditLog.findFirstOrThrow({where:{targetId:id,action:"fact.report.export"}});
    expect(audit.detailJson).toMatchObject({knowledgeEdition:first.id,knowledgeId:row.id});
    expect((await post({action:"restore",parent:second.id,id:first.id})).status).toBe(200);
    expect((await list()).rows[0].name).toBe(row.name);
    await prisma.riskFact.update({where:{id},data:{status:"reopened",reopenCount:1}});
    expect(await factKnowledge(prisma,id,1)).toBeNull();
    expect((await post({action:"link",...target})).status).toBe(409);
  } finally {
    const editions=await prisma.knowledgeEdition.findMany({where:{source},select:{id:true}});
    await prisma.auditLog.deleteMany({where:{OR:[{targetId:id},{targetType:"knowledge",targetId:{in:editions.map(v=>String(v.id))}}]}});
    await prisma.asset.delete({where:{id:asset.id}});
    await prisma.knowledgeEdition.deleteMany({where:{source}});
    await prisma.riskRule.delete({where:{id:rule.id}});
  }
},20000);
