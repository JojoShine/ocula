import type { Prisma } from "@prisma/client";
import { ACTIONABLE_FACT_WHERE } from "./fact-eligibility";
import { type Decision, resolutions } from "./incident-workflow";

type Tx=Prisma.TransactionClient;
export const exclusion=(excludedAt:Date)=>({excludedAt,excludedReason:"false_positive_marked"});
export async function recheckBaseline(tx:Tx,id:string){
  await tx.$executeRaw`INSERT INTO "BaselineRecheck" ("agentId",at,scope)
        SELECT DISTINCT f."agentId",date_bin('5 minutes',f."occurredAt",timestamp '2000-01-01'),'api'
        FROM "FactEvidence" f WHERE f."factId"=${id} AND f."agentId" IS NOT NULL
          AND f."occurredAt">now()-interval '30 days' AND f."occurredAt"<(SELECT max(at)+interval '5 minutes' FROM "BaselineSample")
        ON CONFLICT DO NOTHING`;
}

export class DecisionConflict extends Error {}

export async function resolveSelected(tx:Tx,incidentId:string,rows:Decision[],actor:string,reason:string,at:Date){
  const signals=await tx.incidentSignal.findMany({where:{incidentId,kind:"risk",endedAt:null,
    id:{in:rows.map(row=>row.signalId)}},select:{id:true,sourceId:true,reopenCount:true}});
  if(signals.length!==rows.length || new Set(signals.map(s=>s.sourceId)).size!==rows.length)throw new DecisionConflict();
  const counts={fixed:0,false_positive:0,accepted:0};
  for(const row of rows){
    const signal=signals.find(s=>s.id===row.signalId)!;
    const id=signal.sourceId,cycle=signal.reopenCount??0,status=row.resolution;
    const updated=await tx.riskFact.updateMany({where:{AND:[ACTIONABLE_FACT_WHERE,{id,status:row.status,
      occurrenceCount:row.occurrenceCount,reopenCount:cycle,supersededByFactId:null}]},
      data:{status,resolutionNote:reason,...(status==="false_positive"&&exclusion(at))}});
    if(updated.count!==1)throw new DecisionConflict();
    if(status==="false_positive")await recheckBaseline(tx,id);
    if(status==="fixed")await tx.auditLog.create({data:{actor,action:"fact.verification",targetType:"risk_fact",targetId:id,
      detailJson:{step:"fixed",proof:null,cycle,method:"manual",summary:"",incidentId}}});
    await tx.auditLog.create({data:{actor,action:"fact.update",targetType:"risk_fact",targetId:id,
      detailJson:{incidentId,cycle,previousStatus:row.status,nextStatus:status,resolutionNote:reason}}});
    counts[status]++;
  }
  await tx.incidentSignal.updateMany({where:{incidentId,id:{in:signals.map(s=>s.id)}},data:{endedAt:at,uncertain:false}});
  const active=await tx.incidentSignal.count({where:{incidentId,endedAt:null}});
  const summary=(Object.keys(counts) as (keyof typeof counts)[]).filter(key=>counts[key]).map(key=>resolutions[key]+" "+counts[key]+" 项").join(" · ");
  return {active,summary};
}
