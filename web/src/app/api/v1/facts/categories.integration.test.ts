import {randomUUID} from "node:crypto";
import {expect,it} from "vitest";
import {createSessionToken,getAdminCredentials,SESSION_COOKIE_NAME} from "@/lib/auth";
import prisma from "@/lib/prisma";
import {reviewAttempts} from "../../../../../prisma/review-attempts";
import {GET} from "./route";

it.runIf(process.env.OCULA_TEST_UNIFIED==="1")("groups attempts separately and migrates only complete, undecided evidence once",async()=>{
  const db=new URL(process.env.DATABASE_URL!);
  expect([db.hostname,db.pathname]).toEqual(["127.0.0.1","/unified"]);
  const cookie=SESSION_COOKIE_NAME+"="+createSessionToken(getAdminCredentials().username);
  const asset=await prisma.asset.create({data:{host:randomUUID()+".example.test"}});
  const list=async(kind:string,status="active",extra="")=>{
    const res=await GET(new Request("http://localhost/api/v1/facts?categories=1&groupBy=interface&pageSize=1&assetId="+asset.id+"&kind="+kind+"&status="+status+extra,{headers:{cookie}}));
    expect(res.status).toBe(200);
    return res.json();
  };
  const ids:string[]=[];
  const before=new Date("2025-01-01");
  const failed='{"code":0,"msg":"未知参数","data":null}';
  const weak="WEAK_PASSWORD_LOGIN";
  const sql="SQLI_ATTACK_DETECTED";
  async function add(code:string,status="open",responses=[failed],count=responses.length) {
    const rule=await prisma.riskRule.upsert({where:{code},update:{},create:{
      code,name:code,category:"test",description:"",severity:"high",isBuiltin:true,remediation:"",inTheWild:true,
    }});
    const endpoint=await prisma.apiEndpoint.create({data:{assetId:asset.id,method:"POST",normalizedPath:"/test/"+ids.length}});
    const fact=await prisma.riskFact.create({data:{assetId:asset.id,ruleId:rule.id,endpointId:endpoint.id,
      status,severity:"high",title:"original",occurrenceCount:count,lastSeenAt:before,
      evidences:{create:responses.map(maskedResponseSnippet=>({occurredAt:before,httpStatus:200,authType:"none",
        maskedResponseSnippet,matchedDataTypes:[code===sql?"sqli_payload":"weak_password"]}))}},
      include:{evidences:true}});
    ids.push(fact.id);
    return fact;
  }
  try {
    await add(weak,"open",[failed,failed]);
    const attempt=await add(sql);
    await prisma.attackObservation.create({data:{
      id:randomUUID(),assetId:asset.id,method:"POST",normalizedPath:"/test/1",observedPort:0,
      ruleCode:sql,sourceKind:"history",occurredAt:before,httpStatus:200,outcome:"attempt",
      reason:"request_signal",coverage:"unknown",evidenceId:attempt.evidences[0].id,
    }});
    await add(weak,"confirmed");
    await add(weak,"open",[failed,'{"msg":"登录成功"}']);
    await add(weak,"open",[failed],4);
    const manual=await add(weak);
    await prisma.auditLog.create({data:{actor:"admin",action:"fact.update",targetType:"risk_fact",targetId:manual.id}});
    await add("BULK_SENSITIVE_EXPORT");
    await add("ACTIVE_SECURITY_HEADERS_MISSING");
    const read=()=>prisma.factEvidence.findMany({where:{factId:{in:ids}},orderBy:{id:"asc"}});
    const original=await read();
    const cutoff=new Date("2025-01-02");
    const plan=await reviewAttempts(prisma,cutoff);
    expect(plan).toMatchObject({sql:1,weak:1,added:2,skipped:3});
    await expect(reviewAttempts(prisma,cutoff,"changed")).rejects.toThrow("plan changed");
    expect(await prisma.riskFact.count({where:{assetId:asset.id,status:"observing"}})).toBe(0);
    await reviewAttempts(prisma,cutoff,plan.plan);
    expect(await reviewAttempts(prisma,cutoff)).toMatchObject({sql:0,weak:0,added:0});
    expect(await read()).toEqual(original);
    expect(await prisma.attackObservation.count({where:{assetId:asset.id}})).toBe(3);
    expect(await prisma.auditLog.count({where:{targetId:{in:ids},action:"fact.attempt.review"}})).toBe(2);
    const counts={vulnerabilities:4,confirmed:1,potential:3,attack:2,data:1,hardening:1};
    for(const [kind,total] of Object.entries(counts)){
      expect(await list(kind)).toMatchObject({counts,total});
    }
    expect(await list("attack","active","&search=WEAK_PASSWORD_LOGIN")).toMatchObject({total:1,counts:{attack:1,data:0}});
    expect(await list("attack","observing")).toMatchObject({total:2,counts:{vulnerabilities:0}});
  } finally {
    await prisma.auditLog.deleteMany({where:{targetId:{in:ids}}});
    await prisma.asset.delete({where:{id:asset.id}});
  }
});
