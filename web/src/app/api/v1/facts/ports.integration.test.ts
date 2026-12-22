import { randomUUID } from "node:crypto";
import { expect, it } from "vitest";
import { createSessionToken, getAdminCredentials, SESSION_COOKIE_NAME } from "@/lib/auth";
import prisma from "@/lib/prisma";
import { reviewRisks } from "../../../../../prisma/review-risks";
import { GET } from "./route";

it.runIf(process.env.OCULA_TEST_UNIFIED==="1")("groups only equivalent JWT facts before pagination and preserves port actions",async()=>{
  const db=new URL(process.env.DATABASE_URL!);
  expect([db.hostname,db.pathname]).toEqual(["127.0.0.1","/unified"]);
  const cookie=SESSION_COOKIE_NAME+"="+createSessionToken(getAdminCredentials().username);
  const asset=await prisma.asset.create({data:{host:randomUUID()+".example.test"}});
  const code="QUERY_SENSITIVE_LEAK";
  const rule=await prisma.riskRule.upsert({where:{code},update:{},create:{
    code,category:"data_exposure",severity:"high",name:"Query",description:"",remediation:"",
  }});
  const ids:string[]=[];
  const list=async(params:string)=>{
    const res=await GET(new Request("http://localhost/api/v1/facts?assetId="+asset.id+"&"+params,{headers:{cookie}}));
    expect(res.status).toBe(200);
    return res.json();
  };
  try {
    for(const port of [0,80,81,82,83,84,85,86]){
      const endpoint=await prisma.apiEndpoint.create({data:{
        assetId:asset.id,method:"GET",observedPort:port,normalizedPath:"/example",
      }});
      const phone=port>=84;
      const fact=await prisma.riskFact.create({data:{
        assetId:asset.id,endpointId:endpoint.id,ruleId:rule.id,title:"sample",status:port===85?"confirmed":"open",
        severity:"high",priorityScore:port===80?80:51,occurrenceCount:1,
        evidences:{create:{occurredAt:new Date(),httpStatus:200,authType:"bearer",
          matchedPaths:["$.query."+(phone?"mobile":port===82?"ticket":"openid")],
          matchedDataTypes:port===83?["jwt","email"]:[phone?"cn_phone":"jwt"],
          matchedCount:port===86?2:1}},
      }});
      ids.push(fact.id);
    }
    expect((await list("")).total).toBe(8);
    const grouped="groupBy=interface&status=active";
    const page=await list(grouped+"&pageSize=1");
    expect(page).toMatchObject({total:6,totalPages:6,page:1});
    expect(page.facts[0].ports.map((p:{port:number})=>p.port)).toEqual([80,81,0]);
    expect((await list(grouped+"&factId="+ids[2])).facts[0].id).toBe(ids[2]);
    expect((await list(grouped+"&pageSize=1&page=2")).facts[0].ports).toBeUndefined();
    await prisma.riskFact.update({where:{id:ids[2]},data:{status:"accepted"}});
    expect((await list(grouped)).facts[0].ports).toHaveLength(2);
    await prisma.riskFact.update({where:{id:ids[0]},data:{occurrenceCount:50}});
    await reviewRisks(prisma,false,"all");
    expect((await list(grouped+"&severity=low")).total).toBe(0);
    await reviewRisks(prisma,true,"all");
    await reviewRisks(prisma,true,"all");
    expect((await list(grouped+"&severity=low")).total).toBe(0);
    expect((await list("kind=practice&status=observing")).total).toBe(2);
    expect((await list("kind=practice&severity=low")).total).toBe(6);
    expect((await list("kind=data&severity=low")).total).toBe(6);
    expect((await list("kind=hardening")).total).toBe(0);
    expect((await list("kind=confirmed")).facts).toMatchObject([{id:ids[6],severity:"high"}]);
    expect((await list("kind=potential")).total).toBe(0);
    expect((await list("kind=attack")).total).toBe(0);
    expect((await list(grouped)).facts).toMatchObject([{id:ids[6]}]);
    expect(await prisma.auditLog.count({where:{action:"fact.query.review.v2",targetId:{in:ids}}})).toBe(6);
  } finally {
    await prisma.auditLog.deleteMany({where:{targetId:{in:ids}}});
    await prisma.asset.delete({where:{id:asset.id}});
  }
});

it.runIf(process.env.OCULA_TEST_UNIFIED==="1")("keeps unrelated key matches separate from equal masked static JS previews",async()=>{
  const db=new URL(process.env.DATABASE_URL!);
  expect([db.hostname,db.pathname]).toEqual(["127.0.0.1","/unified"]);
  const cookie=SESSION_COOKIE_NAME+"="+createSessionToken(getAdminCredentials().username);
  const asset=await prisma.asset.create({data:{host:randomUUID()+".example.test"}});
  const code="SECRET_KEY_RESPONSE_LEAK";
  try {
    const rule=await prisma.riskRule.upsert({where:{code},update:{},create:{
      code,category:"secret_leak",severity:"critical",name:"Keys",description:"",remediation:"",
    }});
    for (const port of [80,81,82,83]){
      const endpoint=await prisma.apiEndpoint.create({data:{
        assetId:asset.id,method:"GET",observedPort:port,normalizedPath:"/static/app.js",resourceKind:"static",
      }});
      await prisma.riskFact.create({data:{
        assetId:asset.id,endpointId:endpoint.id,ruleId:rule.id,title:"key",severity:"critical",
        evidences:{create:{occurredAt:new Date(),httpStatus:200,authType:"none",matchedPaths:["$raw"],
          matchedDataTypes:["private_key"],maskedResponseSnippet:port===82?"unrelated":port===83?null:"same bundle"}},
      }});
    }
    const response=await GET(new Request("http://localhost/api/v1/facts?groupBy=interface&ruleCode="+code+"&assetId="+asset.id,{headers:{cookie}}));
    expect(response.status).toBe(200);
    const result=await response.json();
    expect(result.total).toBe(3);
    expect(result.facts.flatMap((f:{ports?:{port:number}[]})=>f.ports?.map(p=>p.port)??[])).toEqual([80,81]);
  } finally {await prisma.asset.delete({where:{id:asset.id}});}
});
