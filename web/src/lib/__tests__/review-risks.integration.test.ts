import { randomUUID } from "node:crypto";
import { PrismaClient } from "@prisma/client";
import { expect, it } from "vitest";
import { reviewRisks } from "../../../prisma/review-risks";
import { SHADOW_FLOW } from "../risk-review";

it.runIf(process.env.OCULA_TEST_UNIFIED==="1")("previews, audits and repeats historical review without touching operator decisions",async()=>{
  const url = new URL(process.env.DATABASE_URL!);
  expect([url.hostname,url.pathname]).toEqual(["127.0.0.1","/unified"]);
  const db = new PrismaClient();
  const asset = await db.asset.create({data:{host:randomUUID()+".example.test"}});
  const ids: string[] = [];
  try {
    const rule = await db.riskRule.upsert({where:{code:SHADOW_FLOW},update:{},create:{
      code:SHADOW_FLOW,category:"inventory",severity:"high",name:"Shadow",description:"",remediation:"",
    }});
    for (const status of ["open","confirmed","open","fixed","false_positive","open"]) {
      const endpoint = await db.apiEndpoint.create({data:{
        assetId:asset.id,normalizedPath:"/case/"+ids.length,method:"POST",
      }});
      const fact = await db.riskFact.create({data:{
        assetId:asset.id,endpointId:endpoint.id,ruleId:rule.id,status,title:"original",severity:"high",
        assignee:ids.length===5?"operator":null,
        evidences:{create:{occurredAt:new Date(),httpStatus:400,authType:"none",matchedPaths:["$.password"],matchedDataTypes:["password"]}},
      }});
      ids.push(fact.id);
    }
    await db.auditLog.create({data:{targetId:ids[2],targetType:"risk_fact",action:"fact.update",actor:"operator"}});
    const states=async()=>Promise.all(ids.map(async id=>(await db.riskFact.findUniqueOrThrow({where:{id}})).status));
    const evidence=()=>db.factEvidence.findMany({where:{factId:{in:ids}},orderBy:{id:"asc"}});
    const before=await evidence();
    await reviewRisks(db);
    expect((await states())[0]).toBe("open");
    await reviewRisks(db,true);
    await reviewRisks(db,true);
    expect(await states()).toEqual(["observing","confirmed","open","fixed","false_positive","open"]);
    expect(await evidence()).toEqual(before);
    expect(await db.auditLog.count({where:{targetId:{in:ids},action:"fact.review.v1"}})).toBe(1);
  } finally {
    await db.auditLog.deleteMany({where:{targetId:{in:ids}}});
    await db.asset.delete({where:{id:asset.id}});
    await db.$disconnect();
  }
});

it.runIf(process.env.OCULA_TEST_UNIFIED==="1")("reviews only unconfirmed passive PII with sufficient retained history",async()=>{
  const url=new URL(process.env.DATABASE_URL!);
  expect([url.hostname,url.pathname]).toEqual(["127.0.0.1","/unified"]);
  const db=new PrismaClient();
  const asset=await db.asset.create({data:{host:randomUUID()+".example.test"}});
  const ids:string[]=[];
  try {
    const code="UNAUTH_SENSITIVE_PLAINTEXT";
    const rule=await db.riskRule.upsert({where:{code},update:{},create:{code,name:code,severity:"critical",category:"authentication",description:"",remediation:""}});
    for (const [status,types,count] of [[200,["bank_card","cn_phone"],19],[403,["china_id_card"],1],
      [200,["private_key"],1],[200,["cn_phone"],21]] as const){
      const endpoint=await db.apiEndpoint.create({data:{assetId:asset.id,method:"GET",normalizedPath:ids.length?"/case/"+ids.length:"/favicon.ico"}});
      const fact=await db.riskFact.create({data:{assetId:asset.id,endpointId:endpoint.id,ruleId:rule.id,
        title:"original",severity:"critical",occurrenceCount:1,evidences:{create:{occurredAt:new Date(),
        authType:"none",matchedPaths:["$.activeDeptIds","$.phone"],matchedCount:count,matchedDataTypes:[...types],httpStatus:status}}}});
      ids.push(fact.id);
    }
    const status=()=>Promise.all(ids.map(async id=>(await db.riskFact.findUniqueOrThrow({where:{id}})).status));
    await reviewRisks(db);
    expect(await status()).toEqual(["open","open","open","open"]);
    await reviewRisks(db,true);
    await reviewRisks(db,true);
    expect(await status()).toEqual(["observing","open","open","open"]);
    const audit=await db.auditLog.findMany({where:{targetId:{in:ids},action:"fact.review.v1"}});
    expect(audit).toHaveLength(1);
    expect(JSON.stringify(audit[0].detailJson)).toContain("配对");
  } finally {
    await db.auditLog.deleteMany({where:{targetId:{in:ids}}});
    await db.asset.delete({where:{id:asset.id}});
    await db.$disconnect();
  }
});
