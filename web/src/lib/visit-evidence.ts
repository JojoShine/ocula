import prisma from "@/lib/prisma";
import {ELIGIBLE_FACT_WHERE,RISK_EVIDENCE_WHERE} from "@/lib/fact-eligibility";

export async function visitEvidence<T extends {id:string;endpointId:string;occurredAt:Date}>(visits:T[]){
  // Link only this exchange. A different visit to the same API is not evidence.
  const visitId={in:visits.map(v=>v.id)};
  const evidence={...RISK_EVIDENCE_WHERE,visitId,fact:{...ELIGIBLE_FACT_WHERE,endpointId:{in:visits.map(v=>v.endpointId)}}};
  const now=new Date();
  const [facts,samples,packets]=await Promise.all([
    prisma.factEvidence.findMany({where:evidence,select:{visitId:true,
      fact:{select:{id:true,endpointId:true,status:true,rule:{select:{name:true}}}}}}),
    prisma.endpointSample.findMany({where:{visitId,ciphertext:{not:null},expiresAt:{gt:now},
      OR:[{id:{startsWith:"err5xx_"},agent:{status:"active"}},{id:{startsWith:"visit_"},agent:{status:"active"}},{id:{startsWith:"sample_"},agent:{samplePackets:true,status:"active"}}]},
      select:{id:true,endpointId:true,visitId:true,authType:true,expiresAt:true,agent:{select:{name:true}}}}),
    prisma.factEvidence.findMany({where:{...evidence,maskedRequestJson:{path:["businessSnapshot"],equals:true},
      AND:{maskedRequestJson:{path:["packetSnapshot"],equals:true}},agent:{status:"active"},
      vault:{is:{OR:[{expiresAt:null},{expiresAt:{gt:now}}]}}},
      select:{id:true,visitId:true,authType:true,agent:{select:{name:true}},fact:{select:{endpointId:true}},vault:{select:{expiresAt:true}}}}),
  ]);
  return visits.map(v=>{
    const err5xx=samples.find(s=>s.id.startsWith("err5xx_") && s.visitId===v.id && s.endpointId===v.endpointId);
    const visitRaw=samples.find(s=>s.id.startsWith("visit_") && s.visitId===v.id && s.endpointId===v.endpointId);
    const risk=packets.find(p=>p.visitId===v.id && p.fact.endpointId===v.endpointId);
    const sample=samples.find(s=>s.id.startsWith("sample_") && s.visitId===v.id && s.endpointId===v.endpointId);
    const packet=err5xx?{id:err5xx.id,agent:err5xx.agent,rule:"5xx 完整报文",authType:err5xx.authType,expiresAt:err5xx.expiresAt.toISOString(),fullRaw:true}
      :visitRaw?{id:visitRaw.id,agent:visitRaw.agent,rule:"明文报文",authType:visitRaw.authType,expiresAt:visitRaw.expiresAt.toISOString(),fullRaw:true}
      :risk?{id:risk.id,agent:risk.agent,rule:"风险证据",authType:risk.authType,expiresAt:risk.vault?.expiresAt?.toISOString(),fullRaw:false}
      :sample?{id:sample.id,agent:sample.agent,rule:"普通采样",authType:sample.authType,expiresAt:sample.expiresAt.toISOString(),fullRaw:false}:null;
    const risks=facts.filter(f=>f.visitId===v.id && f.fact.endpointId===v.endpointId)
      .map(({fact})=>({id:fact.id,name:fact.rule.name,status:fact.status}));
    const {occurredAt,...rest}=v;
    return {...rest,occurredAt:occurredAt.toISOString(),risks,packet};
  });
}
