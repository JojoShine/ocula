import { PrismaClient, type Prisma } from "@prisma/client";
import { accessId, QUERY_RULE, queryAssessment, AUTH_REVIEW, PII_REVIEW, passiveReview, ambiguousNumber, classifyHistorical, credentialContext, passwordMetadata, RESPONSE_RULES, SHADOW_FLOW } from "../src/lib/risk-review";
import { computePriorityScore } from "../src/lib/ingest";
import { parseLocalOverride } from "../src/lib/governance";

const evidence = {
  id:true, attackImpact:true, agentId:true, occurredAt:true, httpStatus:true, authType:true, maskedResponseSnippet:true, maskedRequestJson:true,
  matchedCount:true, matchedDataTypes:true, matchedPaths:true,
} satisfies Prisma.FactEvidenceSelect;
type Sample = Prisma.FactEvidenceGetPayload<{select:typeof evidence}>;

// Reuse a count only when the two rules observed the same exchange. Compare
// masked evidence inside Postgres and never return payloads to the operator.
async function metadataBulk(tx:Prisma.TransactionClient, samples:Sample[]) {
  for (const e of samples) {
    if (!e.agentId || !e.matchedPaths.some(passwordMetadata) || !e.matchedDataTypes.includes("password")) return false;
    const peers = await tx.$queryRaw<{matchedCount:number;matchedPaths:string[];matchedDataTypes:string[]}[]>`
      SELECT b."matchedCount",b."matchedPaths",b."matchedDataTypes"
      FROM "FactEvidence" a JOIN "RiskFact" f ON f.id=a."factId"
      JOIN "RiskFact" g ON g."endpointId"=f."endpointId"
      JOIN "RiskRule" r ON r.id=g."ruleId" AND r.code='SECRET_KEY_RESPONSE_LEAK'
      JOIN "FactEvidence" b ON b."factId"=g.id
      WHERE a.id=${e.id} AND b."agentId"=a."agentId" AND b."occurredAt"=a."occurredAt"
        AND b."httpStatus"=a."httpStatus" AND b."maskedRequestJson"=a."maskedRequestJson"
        AND b."maskedResponseSnippet"=a."maskedResponseSnippet"
        AND b."excludedAt" IS NULL AND g."excludedAt" IS NULL LIMIT 2`;
    if (peers.length!==1 || !classifyHistorical("SECRET_KEY_RESPONSE_LEAK",peers) ||
        !peers[0].matchedPaths.every(p=>e.matchedPaths.includes(p)) ||
        peers[0].matchedCount>e.matchedCount || e.matchedCount-peers[0].matchedCount>=20) return false;
  }
  return samples.length>0;
}

export async function reviewRisks(db:PrismaClient, apply=false, queryScope:boolean | "all" | "cloud-ids"=false) {
  const cloudOnly=queryScope==="cloud-ids";
  const result:Record<string,number> = {};
  let cursor = "";
  for (;;) {
    const page = await db.riskFact.findMany({
      where:{id:{gt:cursor},excludedAt:null,status:"open",source:"passive_traffic",
        resolutionNote:null,assignee:null,reopenCount:0,asset:{inventoryExcluded:false},
        ...(cloudOnly && {evidences:{some:{matchedDataTypes:{hasSome:["aliyun_ak","aws_ak"]}}}}),
        rule:{isBuiltin:true,inTheWild:false,code:{in:queryScope && !cloudOnly ? [QUERY_RULE] : RESPONSE_RULES}}},
      orderBy:{id:"asc"},take:50,select:{id:true},
    });
    if (!page.length) break;
    for (const {id} of page) {
      cursor=id;
      const decision = await db.$transaction(async tx=>{
        const f=await tx.riskFact.findUnique({where:{id},include:{
          rule:true,asset:{select:{inventoryExcluded:true,exposure:true,environment:true}},
          endpoint:{select:{isShadow:true,method:true,normalizedPath:true}},
          evidences:{where:{excludedAt:null},select:evidence},
        }});
        if (!f || f.status!=="open" || f.excludedAt || f.assignee || f.resolutionNote || f.reopenCount ||
            f.source!=="passive_traffic" || f.asset.inventoryExcluded || f.rule.inTheWild ||
            parseLocalOverride(f.rule.localOverrideJson) || !f.evidences.length) return;
        const code=f.rule.code;
        if (cloudOnly && (f.occurrenceCount!==f.evidences.length || f.evidences.some(e=>
          e.attackImpact || !e.matchedDataTypes.length || !e.matchedDataTypes.every(accessId) ||
          !e.matchedPaths.length || e.matchedPaths.includes("$raw")))) return;
        if (code===QUERY_RULE) {
          if (!queryScope || f.rule.mode!=="enforce" || !f.rule.isBuiltin || f.rule.severity!=="high" ||
              f.evidences.some(e=>e.attackImpact || !e.matchedDataTypes.length || !e.matchedPaths.length ||
                !e.matchedPaths.every(p=>p.startsWith("$.query.")))) return;
          const types=f.evidences.flatMap(e=>e.matchedDataTypes);
          if (queryScope===true && !types.every(t=>t==="cn_phone")) return;
          const grade=queryAssessment(types);
          const status=grade.review.confidence==="watch" ? "observing" : "open";
          const title=grade.title+" ("+f.endpoint.method+" "+f.endpoint.normalizedPath+")";
          if (f.severity===grade.severity && f.title===title || await tx.auditLog.findFirst({
            where:{targetType:"risk_fact",targetId:id,action:{in:["fact.update","fact.verification","fact.query.review.v2"]}},
            select:{id:true},
          })) return;
          const priorityScore=computePriorityScore({severity:grade.severity, exposure:f.asset.exposure,environment:f.asset.environment,
            isShadow:f.endpoint.isShadow,occurrenceCount:f.occurrenceCount,maxAffectedRecords:f.maxAffectedRecords});
          const after={severity:grade.severity,status,title,priorityScore};
          if (apply) {
            const changed=await tx.riskFact.updateMany({where:{id,status:"open",excludedAt:null,source:f.source,
              severity:f.severity,occurrenceCount:f.occurrenceCount,lastSeenAt:f.lastSeenAt,assignee:null,resolutionNote:null,
              reopenCount:0,rule:{updatedAt:f.rule.updatedAt}},data:after});
            if (!changed.count) return;
            await tx.auditLog.create({data:{actor:"system",action:"fact.query.review.v2",targetType:"risk_fact",targetId:id,
              detailJson:{code,reason:grade.review.reason,retained:f.evidences.length,occurrences:f.occurrenceCount,
                before:{status:f.status,severity:f.severity,priorityScore:f.priorityScore,title:f.title},after}}});
          }
          return code+"."+grade.severity+"."+status;
        }
        if (code!==SHADOW_FLOW && f.occurrenceCount!==f.evidences.length) return;
        let review=classifyHistorical(code,f.evidences);
        if (!review && (code===AUTH_REVIEW || code===PII_REVIEW) && f.evidences.every(e=>
          e.httpStatus>=200 && e.httpStatus<300 && (code===PII_REVIEW || e.authType==="none") &&
          e.matchedDataTypes.length>0 && e.matchedDataTypes.every(t=>
            ["cn_phone","china_id_card","bank_card","email"].includes(t) ||
            (t==="jwt" && f.endpoint.method==="POST" &&
              e.matchedPaths.some(p=>/^\$(?:\.data)?(?:\.session)?\.(?:access_?token|token)$/i.test(p)) &&
              e.matchedDataTypes.some(v=>v==="cn_phone" || v==="china_id_card"))) &&
          e.matchedCount<20)) {
          review=passiveReview(code,f.endpoint.normalizedPath);
        }
        if (!review && code==="UNAUTH_SENSITIVE_PLAINTEXT" && f.evidences.every(e=>
          e.matchedDataTypes.length===1 && e.matchedPaths.length>0 && e.matchedCount===1 &&
          e.matchedPaths.every(path=>ambiguousNumber(path,e.matchedDataTypes[0])))) {
          review={confidence:"watch",reason:"仅命中单个无明确字段上下文的数字，无法确认其为敏感数据。"};
        }
        if (!review && code==="SECRET_KEY_RESPONSE_LEAK") {
          const contexts=f.evidences.map(e=>credentialContext(f.endpoint.method,f.endpoint.normalizedPath,
            e.httpStatus,e.matchedDataTypes,e.matchedPaths,e.maskedResponseSnippet,
            /"password"/i.test(JSON.stringify(e.maskedRequestJson).replaceAll('\\',''))));
          if (contexts.every(Boolean)) review=contexts[0];
        }
        if (!review && code==="EXCESSIVE_PII_EXPOSURE" && f.evidences.every(e=>
          e.matchedDataTypes.includes("jwt") && e.matchedDataTypes.filter(t=>t!=="jwt").length<3)) {
          review={confidence:"watch",reason:"会话令牌不计作个人信息类型，剩余类型不足三类。"};
        }
        if (!review && code==="BULK_SENSITIVE_EXPORT" && await metadataBulk(tx,f.evidences)) {
          review={confidence:"watch",reason:"扣除同一响应的密码状态字段后不足批量阈值。"};
        }
        if (!review || await tx.auditLog.findFirst({where:{targetType:"risk_fact",targetId:id,action:{in:["fact.update","fact.verification"]}},select:{id:true}})) return;
        if (apply) {
          const severity=code==="UNAUTH_SENSITIVE_PLAINTEXT" || f.evidences.some(e=>e.matchedDataTypes.includes("china_id_card")) ? "medium":"low";
          const priorityScore=computePriorityScore({severity, exposure:f.asset.exposure,environment:f.asset.environment,
            isShadow:f.endpoint.isShadow,occurrenceCount:f.occurrenceCount});
          const title=(cloudOnly ? "云访问密钥 ID 待核实" : code===AUTH_REVIEW ? "敏感字段返回，鉴权待核实" : code===PII_REVIEW ? "多类个人信息返回，用途待核实" : code===SHADOW_FLOW ? "待核实的影子接口数据流" : "历史字段命中待复核")+
            ` (${f.endpoint.method} ${f.endpoint.normalizedPath})`;
          const after={severity,priorityScore,status:"observing",title};
          const changed=await tx.riskFact.updateMany({where:{id,status:"open",excludedAt:null,
            severity:f.severity,source:f.source,occurrenceCount:f.occurrenceCount,lastSeenAt:f.lastSeenAt,assignee:null,resolutionNote:null},data:after});
          if (!changed.count) return;
          await tx.auditLog.create({data:{actor:"system",action:"fact.review.v1",targetType:"risk_fact",targetId:id,
            detailJson:{code,reason:review.reason,before:{status:f.status,severity:f.severity,priorityScore:f.priorityScore,title:f.title},after}}});
        }
        return code;
      });
      if (decision) result[decision]=(result[decision]??0)+1;
    }
  }
  return result;
}

if (process.argv[1]?.endsWith("/review-risks.ts")) {
  const db=new PrismaClient();
  const apply=process.argv[2]==="--apply";
  reviewRisks(db,apply,process.argv.includes("--cloud-ids") ? "cloud-ids" : process.argv.includes("--query") ? "all" : process.argv.includes("--query-phones")).then(counts=>console.log(JSON.stringify({apply,counts})))
    .catch(e=>{console.error("Risk review failed",e.name,e.code);process.exitCode=1;})
    .finally(()=>db.$disconnect());
}
