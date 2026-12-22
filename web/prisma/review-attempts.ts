import {createHash} from "node:crypto";
import {PrismaClient, type Prisma} from "@prisma/client";
import {parseLocalOverride} from "../src/lib/governance";
import {computePriorityScore} from "../src/lib/ingest";
import {WEAK_RULE, passwordOutcome, requestAssessment} from "../src/lib/risk-review";

const SQL_RULE="SQLI_ATTACK_DETECTED";

// Preview and apply use the same snapshot checks. A changed plan aborts the transaction.
export async function reviewAttempts(db:PrismaClient,before:Date,expected?:string) {
  return db.$transaction(async tx=>{
    if (!expected) await tx.$executeRawUnsafe("SET TRANSACTION READ ONLY");
    const scope={
      status:"open",source:"passive_traffic",severity:"high",reopenCount:0,
      lastSeenAt:{lt:before},assignee:null,resolutionNote:null,excludedAt:null,supersededByFactId:null,
      asset:{inventoryExcluded:false},rule:{isBuiltin:true,mode:"enforce",code:{in:[SQL_RULE,WEAK_RULE]}},
    } satisfies Prisma.RiskFactWhereInput;
    const rows=await tx.riskFact.findMany({where:scope,orderBy:{id:"asc"},include:{
      rule:{select:{code:true,updatedAt:true,localOverrideJson:true,inTheWild:true}},
      asset:{select:{exposure:true,environment:true}},
      endpoint:{select:{isShadow:true,normalizedPath:true,method:true,observedPort:true}},
      evidences:{orderBy:{id:"asc"},select:{id:true,httpStatus:true,occurredAt:true,attackImpact:true,
        excludedAt:true,matchedDataTypes:true,maskedResponseSnippet:true}},
    }});
    const fingerprint=createHash("sha256").update(before.toISOString());
    let weak=0,sql=0,added=0;
    for (const f of rows) {
      const code=f.rule.code;
      const password=code===WEAK_RULE;
      const evidence=f.evidences;
      if (parseLocalOverride(f.rule.localOverrideJson) || !evidence.length ||
          f.occurrenceCount!==evidence.length || evidence.some(e=>e.excludedAt || e.attackImpact || e.occurredAt>=before ||
            e.matchedDataTypes.length!==1 || e.matchedDataTypes[0]!== (password?"weak_password":"sqli_payload") ||
            (password && passwordOutcome(e.httpStatus,e.maskedResponseSnippet)!=="rejected"))) continue;
      if (await tx.auditLog.findFirst({where:{targetType:"risk_fact",targetId:f.id,
          action:{in:["fact.update","fact.verification","fact.attempt.review"]}},select:{id:true}})) continue;

      const ids=evidence.map(e=>e.id);
      const observed=await tx.attackObservation.findMany({where:{
        assetId:f.assetId,ruleCode:code,OR:[{evidenceId:{in:ids}},{legacyEvidenceId:{in:ids}}],
      },select:{outcome:true,evidenceId:true,legacyEvidenceId:true}});
      const linked=new Set(observed.map(o=>o.evidenceId??o.legacyEvidenceId));
      if (observed.some(o=>o.outcome!=="attempt") || (!password && ids.some(id=>!linked.has(id)))) continue;
      const missing=evidence.filter(e=>!linked.has(e.id));
      const {title,review}=requestAssessment(code,evidence[0].httpStatus,evidence[0].maskedResponseSnippet);
      const {method,normalizedPath,observedPort,isShadow}=f.endpoint;
      const after={status:"observing",severity:"low",title:title+" ("+method+" "+normalizedPath+")",
        priorityScore:computePriorityScore({...f.asset,isShadow,severity:"low",inTheWild:f.rule.inTheWild,
          maxAffectedRecords:f.maxAffectedRecords,occurrenceCount:f.occurrenceCount})};
      fingerprint.update(JSON.stringify([f.id,f.lastSeenAt,f.rule.updatedAt,ids,missing.map(e=>e.id),after]));
      if (password) weak++; else sql++;
      added+=missing.length;
      if (!expected) continue;
      const changed=await tx.riskFact.updateMany({where:{...scope,id:f.id,occurrenceCount:f.occurrenceCount,
        lastSeenAt:f.lastSeenAt,rule:{...scope.rule,updatedAt:f.rule.updatedAt}},data:after});
      if (changed.count!==1) throw new Error("Concurrent disposition");
      if (missing.length) await tx.attackObservation.createMany({data:missing.map(e=>({
        id:"legacy:"+e.id,legacyEvidenceId:e.id,assetId:f.assetId,ruleCode:code,method,normalizedPath,observedPort,
        sourceKind:"history",occurredAt:e.occurredAt,httpStatus:e.httpStatus,outcome:"attempt",
        reason:"request_signal",coverage:"unknown",
      }))});
      await tx.auditLog.create({data:{actor:"system",action:"fact.attempt.review",targetType:"risk_fact",targetId:f.id,
        detailJson:{code,reason:review.reason,retained:ids.length,added:missing.length,
          before:{status:f.status,severity:f.severity,title:f.title,priorityScore:f.priorityScore},after}}});
    }
    const plan=fingerprint.digest("hex");
    if (expected && expected!==plan) throw new Error("Review plan changed");
    return {weak,sql,added,skipped:rows.length-weak-sql,plan};
  },{isolationLevel:"Serializable",timeout:15000});
}

if (process.argv[1]?.endsWith("/review-attempts.ts")) {
  const db=new PrismaClient();
  const [before,expected]=process.argv.slice(2);
  reviewAttempts(db,new Date(before),expected).then(result=>console.log(JSON.stringify(result)))
    .catch(e=>{console.error("Attempt review failed",e.name,e.code);process.exitCode=1;})
    .finally(()=>db.$disconnect());
}
