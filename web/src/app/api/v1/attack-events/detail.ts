import {jsonError} from "@/lib/api-auth";
import {assignEndpoint,type BusinessRule} from "@/lib/business";
import {ipProfile} from "@/lib/ip-location";
import type {Trace} from "@/lib/attack-trace";
import {ELIGIBLE_FACT_WHERE,RISK_EVIDENCE_WHERE} from "@/lib/fact-eligibility";
import prisma from "@/lib/prisma";

export async function detail(id:string) {
  const item=await prisma.attackObservation.findFirst({
    where:{id,asset:{inventoryExcluded:false}},include:{asset:{select:{host:true}}},
  });
  if (!item) return jsonError("记录不存在",404);
  const trace=(item.trace??{}) as Trace;
  const {assetId,method,normalizedPath,observedPort}=item;
  const evidenceId=item.evidenceId??item.legacyEvidenceId;
  const [agent,endpoint,systems,evidence,profile,forwardedProfile]=await Promise.all([
    trace.agentId ? prisma.agentNode.findUnique({where:{id:trace.agentId},select:{name:true,mode:true}}) : null,
    prisma.apiEndpoint.findFirst({where:{assetId,method,normalizedPath,observedPort},select:{businessId:true,id:true}}),
    prisma.businessSystem.findMany({select:{id:true,name:true,rules:true}}),
    evidenceId ? prisma.factEvidence.findFirst({where:{id:evidenceId,AND:[RISK_EVIDENCE_WHERE,{fact:{...ELIGIBLE_FACT_WHERE,assetId}}]},
      select:{factId:true}}) : null,
    ipProfile(item.sourceIp),ipProfile(trace.forwarded?.[0]||trace.realIp||null),
  ]);
  const owner=assignEndpoint({host:item.asset.host,observedPort,normalizedPath,businessId:endpoint?.businessId??null},
    systems.map(s=>({...s,rules:s.rules as BusinessRule[]})));
  const business=systems.find(s=>s.id===owner.id);
  const [resources,incident]=await Promise.all([
    business ? prisma.businessSystem.findUnique({where:{id:business.id},select:{
      agents:{select:{name:true},take:10},devices:{select:{name:true},take:10},
    }}) : null,
    evidence ? prisma.incidentSignal.findFirst({where:{kind:"risk",sourceId:evidence.factId,
      openedAt:{lte:item.occurredAt},OR:[{endedAt:null},{endedAt:{gte:item.occurredAt}}]},
      select:{incidentId:true},orderBy:{openedAt:"desc"}}) : null,
  ]);
  return Response.json({trace,agent,profile,forwardedProfile,sourceIp:item.sourceIp,sourceBasis:item.sourceBasis,
    business:business?.name,assignment:owner.reason,hosts:[...new Set([...(resources?.agents??[]),...(resources?.devices??[])].map(h=>h.name))],
    factId:evidence?.factId,incidentId:incident?.incidentId},{headers:{"Cache-Control":"no-store"}});
}
