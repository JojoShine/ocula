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

it.runIf(process.env.OCULA_TEST_UNIFIED==="1")("reviews only complete login sessions and preserves historical evidence",async()=>{
  const url=new URL(process.env.DATABASE_URL!);
  expect([url.hostname,url.pathname]).toEqual(["127.0.0.1","/unified"]);
  const db=new PrismaClient();
  const asset=await db.asset.create({data:{host:randomUUID()+".test"}});
  const ids:string[]=[];
  try {
    const code="SECRET_KEY_RESPONSE_LEAK";
    const rule=await db.riskRule.upsert({where:{code},update:{},create:{
      code,category:"secret",severity:"critical",name:"secret",description:"",remediation:"",
    }});
    for(const scenario of ["single","mixed","confirmed","ambiguous","incomplete","missing","manual","unrelated","repeat",
      "bind","bind-short","bind-unknown","bind-mixed","bind-impact","bind-manual","bind-confirmed"]){
      const binding=scenario.startsWith("bind");
      const tokens=binding?["$.data.token"]:["$.data.accessToken","$.data.refreshToken"];
      const request=binding?["$.phone","$.code",scenario==="bind-unknown"?"$.other":"$.wxLoginCode"]:
        scenario==="ambiguous"?["$.code","$.other"]:["$.code"];
      const shape=Object.fromEntries(request.slice(0,scenario==="bind-short"?2:request.length).map((_,i)=>["字段 "+(i+1),"[已遮蔽]"]));
      const endpoint=await db.apiEndpoint.create({data:{assetId:asset.id,method:"POST",
        normalizedPath:"/"+scenario+(binding?"/binding/verify-and-bind":scenario==="unrelated"?"/details":"/auth/silent-login"),
        requestKeysJson:request,responseKeysJson:[...tokens,binding?"$.data.user.id":"$.data.expiresIn"]}});
      const occurredAt=new Date(),visitId=randomUUID();
      await db.apiVisit.create({data:{id:visitId,endpointId:endpoint.id,occurredAt,agentId:"test",fingerprint:randomUUID(),
        bytes:500,httpStatus:200,sensitive:2,sensitiveTypes:["jwt","cn_phone"],incomplete:scenario==="incomplete",
        observedBy:["network"],hashes:[],resumed:false,anonymous:true,alerts:[]}});
      const fact=await db.riskFact.create({data:{assetId:asset.id,endpointId:endpoint.id,ruleId:rule.id,
        occurrenceCount:scenario==="missing"?2:1,status:scenario.endsWith("confirmed")?"confirmed":"open",title:"original",severity:"critical",
        evidences:{create:{occurredAt,visitId,httpStatus:200,authType:"none",matchedCount:scenario==="repeat"?3:tokens.length,
          attackImpact:scenario==="bind-impact"?"impact":null,
          matchedPaths:tokens,matchedDataTypes:scenario.endsWith("mixed")?["jwt","private_key"]:["jwt"],maskedRequestJson:{
            bodyPreview:{kind:"json",shape:JSON.stringify(shape)},
            fieldRefs:tokens.map(jsonPath=>({jsonPath,dataType:"jwt",direction:"response_body"})),
          }}}}});
      ids.push(fact.id);
      if(scenario.endsWith("manual"))await db.auditLog.create({data:{targetId:fact.id,targetType:"risk_fact",action:"fact.verification",actor:"operator"}});
    }
    const evidence=()=>db.factEvidence.findMany({where:{factId:{in:ids}},orderBy:{id:"asc"}});
    const before=await evidence();
    expect(await reviewRisks(db,false,"login-jwt")).toEqual({[code]:2});
    expect(await db.riskFact.count({where:{assetId:asset.id,status:"observing"}})).toBe(0);
    expect(await reviewRisks(db,true,"login-jwt")).toEqual({[code]:2});
    expect(await reviewRisks(db,true,"login-jwt")).toEqual({});
    const reviewed=await db.riskFact.findMany({where:{assetId:asset.id,status:"observing"},select:{id:true,severity:true}});
    expect(reviewed).toHaveLength(2);
    expect(reviewed).toEqual(expect.arrayContaining([{id:ids[0],severity:"low"},{id:ids[9],severity:"low"}]));
    expect(await evidence()).toEqual(before);
    expect(await db.auditLog.count({where:{targetId:{in:ids},action:"fact.review.v1"}})).toBe(2);
  } finally {
    await db.auditLog.deleteMany({where:{targetId:{in:ids}}});
    await db.asset.delete({where:{id:asset.id}});
    await db.$disconnect();
  }
});
