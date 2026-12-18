import { affectsEvidence } from "@/lib/field-review";
import { factKnowledge } from "@/lib/knowledge";
import { routeMap, nodeLabels } from "@/lib/api-routing";
import { createHash } from "node:crypto";
import { jsonError, requireAdminSession } from "@/lib/api-auth";
import { ELIGIBLE_FACT_WHERE } from "@/lib/fact-eligibility";
import { captureProof, verificationHistory } from "@/lib/fact-verification";
import { renderRiskReport } from "@/lib/risk-report";
import prisma from "@/lib/prisma";

export async function POST(req: Request, {params}: {params: Promise<{id:string}>}) {
  const auth = requireAdminSession(req);
  if (!auth.ok) return auth.response;
  const { id } = await params;
  if (!id) return jsonError("缺少风险编号",400);

  const fact = await prisma.riskFact.findFirst({
    where: { ...ELIGIBLE_FACT_WHERE, id },
    select: {
      id:true, assetId:true, endpointId:true, status:true, severity:true, occurrenceCount:true, reopenCount:true, firstSeenAt:true, lastSeenAt:true,
      asset:{select:{host:true,environment:true}},
      endpoint:{select:{method:true,normalizedPath:true,observedPort:true}},
      rule:{select:{code:true,name:true,description:true,remediation:true}},
    },
  });
  if (!fact) return jsonError("风险不存在或已排除",404);
  if (!["confirmed","fixed"].includes(fact.status)) return jsonError("请先确认该风险",409);

  const history = await verificationHistory(prisma,id,fact.reopenCount);
  const confirmation = history.find(item=>item.step==="confirm");
  if (!confirmation && fact.status==="fixed") return jsonError("该修复记录没有关联的风险确认",409);
  const proof = confirmation?.proof ?? await captureProof(prisma,id);
  if (!proof) return jsonError("缺少可用证据",409);
  if (proof.types.length) {
    const affected=await prisma.sensitiveField.findMany({where:{endpointId:fact.endpointId,
      reviewState:{in:["excluded","pending"]},dataType:{in:proof.types}},
      select:{dataType:true,direction:true,jsonPath:true}});
    const original=affected.length?await prisma.factEvidence.findFirst({where:{id:proof.id,factId:id},
      select:{matchedDataTypes:true,matchedPaths:true,maskedRequestJson:true}}):null;
    if(affected.some(f=>!original || affectsEvidence(f,original)))return jsonError("该证据涉及待复核或已排除的字段，请复核字段与风险证据后重新出具报告",409);
  }
  const latest = history[0];
  const generated = new Date();
  const mapping=await routeMap(prisma,fact.assetId);
  let routing;
  if (mapping) {
    const evidence=await prisma.factEvidence.findFirst({where:{id:proof.id,factId:id,excludedAt:null},select:{agent:{select:{id:true,name:true}}}});
    const port=fact.endpoint.observedPort;
    const agent=evidence?.agent;
    const nodes=agent ? nodeLabels(mapping,[agent],port,[agent.id]) : [];
    if (nodes.length || mapping.entries.some(v=>v.endsWith(":"+port)) || mapping.nodes.some(n=>n.port===port)) {
      routing={entries:mapping.entries,nodes};
    }
  }
  const knowledge=await factKnowledge(prisma,id,fact.reopenCount);
  const pdf = await renderRiskReport({knowledge,fact, proof, confirmation, latest, generated,routing});
  const digest = createHash("sha256").update(pdf).digest("hex");
  await prisma.auditLog.create({data:{
    actor:auth.username,action:"fact.report.export",targetType:"risk_fact",targetId:id,
    detailJson:{sha256:digest,evidenceId:proof.id,status:fact.status,cycle:fact.reopenCount,knowledgeEdition:knowledge?.editionId??null,knowledgeId:knowledge?.entry.id??null},
  }});
  return new Response(new Uint8Array(pdf),{headers:{
    "Content-Type":"application/pdf",
    "Content-Disposition":'attachment; filename="ocula-risk-'+digest.slice(0,12)+'.pdf"',
    "Cache-Control":"private, no-store",
    "X-Content-Type-Options":"nosniff",
  }});
}
