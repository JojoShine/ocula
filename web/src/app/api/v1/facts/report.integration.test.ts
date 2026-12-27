import { createHash, randomUUID } from "node:crypto";
import { expect, it } from "vitest";
import { createSessionToken, getAdminCredentials, SESSION_COOKIE_NAME } from "@/lib/auth";
import prisma from "@/lib/prisma";
import { GET as workbench } from "../workbench/route";
import { GET as facts } from "./route";
import { GET, PATCH } from "./[id]/route";
import { POST } from "./[id]/report/route";

it.runIf(process.env.OCULA_TEST_UNIFIED==="1")("binds one evidence to admin confirmation and exports a report through failed and successful reviews",async()=>{
  const db=new URL(process.env.DATABASE_URL!);
  expect([db.hostname,db.pathname]).toEqual(["127.0.0.1","/unified"]);
  const cookie=SESSION_COOKIE_NAME+"="+createSessionToken(getAdminCredentials().username);
  const asset=await prisma.asset.create({data:{host:randomUUID()+".example.test"}});
  const rule=await prisma.riskRule.create({data:{code:"REPORT_"+randomUUID(),category:"secret_leak",
    severity:"critical",name:"密钥检测",description:"模拟风险",remediation:"轮换密钥"}});
  const id=randomUUID(), evidenceId=randomUUID();
  const ctx={params:Promise.resolve({id})};
  const url="http://localhost/api/v1/facts/"+id;
  const request=()=>new Request(url+"/report",{method:"POST",headers:{cookie}});
  const save=(status:string,verification:object)=>PATCH(new Request(url,{
    method:"PATCH",headers:{cookie,"content-type":"application/json"},
    body:JSON.stringify({status,verification,resolutionNote:"INTERNAL-NOTE"}),
  }),ctx);
  const outstanding=async()=>{
    const read=(path:string)=>new Request("http://localhost/api/v1/"+path,{headers:{cookie}});
    const board=await (await workbench(read("workbench"))).json();
    const list=await (await facts(read("facts?groupBy=interface&kind=confirmed"))).json();
    expect(board.confirmed).toEqual(list.total);
    return board.confirmed;
  };
  const confirm={step:"confirm",method:"artifact",evidenceId,summary:"已核对模拟构建产物"};
  try {
    const endpoint=await prisma.apiEndpoint.create({data:{
      assetId:asset.id,method:"GET",observedPort:80,normalizedPath:"/static/app.js?token=DO-NOT-EXPORT",
    }});
    const common={httpStatus:200,authType:"none",matchedPaths:["$raw"],matchedDataTypes:["private_key"]};
    await prisma.riskFact.create({data:{id,assetId:asset.id,endpointId:endpoint.id,ruleId:rule.id,title:"测试",severity:"low",
      evidences:{create:[
        {...common,id:evidenceId,occurredAt:new Date(Date.now()-15000),maskedResponseSnippet:"PRIVATE-SNIPPET",
          maskedRequestJson:{artifactSha256:"a".repeat(64),riskReview:{confidence:"high",keyEvidence:"pem_parsed",reason:"INTERNAL-REASON"}}},
        {...common,occurredAt:new Date(),httpStatus:201},
      ]}}});
    const before=await outstanding();
    expect((await POST(new Request(url),ctx)).status).toBe(401);
    expect((await POST(request(),ctx)).status).toBe(409);
    expect((await save("confirmed",{...confirm,summary:"Bearer fixture"})).status).toBe(400);
    expect((await save("confirmed",{...confirm,evidenceId:randomUUID()})).status).toBe(409);
    expect((await save("confirmed",{...confirm,method:"evidence",summary:"",impact:"bulk"})).status).toBe(400);
    expect((await save("confirmed",{...confirm,impact:"invalid"})).status).toBe(400);
    expect((await save("confirmed",{...confirm,impact:"unauthorized"})).status).toBe(200);
    expect((await prisma.riskFact.findUniqueOrThrow({where:{id}})).severity).toBe("high");
    expect((await save("confirmed",{...confirm,impact:"bulk"})).status).toBe(200);
    expect((await prisma.riskFact.findUniqueOrThrow({where:{id}})).severity).toBe("critical");
    expect(await outstanding()).toBe(before+1);
    const {fact}=await (await GET(new Request(url,{headers:{cookie}}),ctx)).json();
    expect(fact.verifications[0].proof).toMatchObject({id:evidenceId,keyEvidence:"pem_parsed",status:200,digest:"a".repeat(64)});
    expect(JSON.stringify(fact.verifications)).not.toMatch(/PRIVATE-SNIPPET|INTERNAL-/);
    const pdf=await POST(request(),ctx);
    expect(pdf.headers.get("content-type")).toBe("application/pdf");
    expect(pdf.headers.get("cache-control")).toContain("no-store");
    expect(pdf.headers.get("content-disposition")).toContain("attachment");
    const bytes=Buffer.from(await pdf.arrayBuffer());
    expect(bytes.subarray(0,5).toString()).toBe("%PDF-");
    const log=await prisma.auditLog.findFirstOrThrow({where:{targetId:id,action:"fact.report.export"}});
    expect(log.detailJson).toMatchObject({evidenceId,sha256:createHash("sha256").update(bytes).digest("hex")});
    expect((await save("fixed",{step:"failed",method:"manual",summary:"仍可见"})).status).toBe(400);
    expect((await save("confirmed",{step:"failed",method:"manual",summary:"仍可见"})).status).toBe(200);
    expect((await prisma.riskFact.findUniqueOrThrow({where:{id}})).status).toBe("confirmed");
    expect((await save("fixed",{step:"passed",method:"owner",summary:"已完成轮换并复核"})).status).toBe(200);
    expect((await POST(request(),ctx)).status).toBe(200);
    expect(await outstanding()).toBe(before);
    await prisma.riskFact.update({where:{id},data:{status:"reopened",reopenCount:1}});
    expect((await POST(request(),ctx)).status).toBe(409);
    await prisma.riskFact.update({where:{id},data:{status:"fixed"}});
    expect((await POST(request(),ctx)).status).toBe(409);
    await prisma.asset.update({where:{id:asset.id},data:{inventoryExcluded:true}});
    expect((await POST(request(),ctx)).status).toBe(404);
  } finally {
    await prisma.auditLog.deleteMany({where:{targetId:id}});
    await prisma.asset.delete({where:{id:asset.id}});
    await prisma.riskRule.delete({where:{id:rule.id}});
  }
},15000);
