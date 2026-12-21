import type { Prisma, SensitiveField } from "@prisma/client";
import { z } from "zod";
import { ambiguousNumber, businessIdentifier, passwordMetadata } from "./risk-review";
import type { IngestFinding } from "./protocol";

export const detectorVersion="field-20261221.1";
export const visibleFields = {reviewState:{in:["active","confirmed"]}};
export const fieldSelection=z.object({id:z.string().min(1).max(128),revision:z.number().int().nonnegative()}).strict();
type Signal=Pick<SensitiveField,"dataType"|"direction"|"jsonPath">;
export function weakRequestSignal(f:Signal) {
  if(f.direction!=="request_body")return null;
  if(f.dataType==="jwt" && f.jsonPath==="$raw")
    return "未解析的请求文本中有 JWT 格式片段，无法区分正常认证与业务字段";
  if(["cn_phone","bank_card","china_id_card"].includes(f.dataType) && /^\$\.(header|body)$/i.test(f.jsonPath))
    return "请求封装字段内匹配数字，缺少具体字段语义，需核对是否为业务编号或日志片段";
  return null;
}

export function fieldConcern(f:Signal,resource:string,path:string) {
  const weak=weakRequestSignal(f);
  if(weak)return weak;
  const {direction:d,jsonPath:p,dataType:t}=f;
  const body=d==="request_body"||d==="response_body";
  if(body && t==="password" && passwordMetadata(p))return "密码配置或状态字段";
  if((t==="cn_phone"||t==="bank_card"||t==="china_id_card")){
    if(body && t!=="china_id_card" && /\.(?:correlation|span|event|message|job|ticket|audit|log|sequence)[_-]?(?:id|no|number)$/i.test(p))
      return "业务流水或追踪编号匹配号码格式，需核实字段用途";
    if(body && businessIdentifier(p)) return "业务编号与敏感号码特征重叠";
    if(d==="header" && /(?:^|\.)(?:traceparent|(?:x-)?(?:request|trace|correlation)-id)$/i.test(p))return "追踪标识中的数字";
    if(p==="$raw" || ambiguousNumber(p,t))return "非结构化文本或链接中的数字";
    if(d==="response_body" && (resource==="static" || /\.(?:ico|png|jpe?g|gif|webp|woff2?|css)$/i.test(path)))return "资源类型与敏感响应不一致";
  }
  return null;
}

export function signalRank(f:IngestFinding,concern:string|null) {
  if(f.keyEvidence==="pem_parsed"||f.keyEvidence==="secret_complex")return 3;
  if(!concern && f.jsonPath!=="$raw" && /(?:mobile|phone|bankcard|idcard|identitynumber|cardnumber)$/i.test(f.jsonPath))return 2;
  return concern?0:1;
}

export class FieldConflict extends Error {}
type Change={state:"confirmed"|"excluded"|"active"|"pending";reason:string;actor:string;batch?:string;rank?:number};
export async function changeField(tx:Prisma.TransactionClient,f:SensitiveField,change:Change) {
  const {state,reason,actor,batch,rank}=change;
  const saved=await tx.sensitiveField.updateMany({where:{id:f.id,reviewRevision:f.reviewRevision},
    data:{reviewState:state,reviewReason:reason,reviewRevision:{increment:1},reviewBatch:batch??null,
      ...(rank!==undefined&&{signalRank:rank})}});
  if(!saved.count)throw new FieldConflict();
  await tx.auditLog.create({data:{actor,action:"field.review",targetType:"sensitive_field",targetId:f.id,
    detailJson:{endpointId:f.endpointId,direction:f.direction,jsonPath:f.jsonPath,dataType:f.dataType,
      before:f.reviewState,after:state,reason,revision:f.reviewRevision+1,detectorVersion,batch:batch??null}}});
  if (state==="excluded") {
    // Only downgrade unresolved, exclusively linked findings. Legacy arrays cannot prove direction.
    const facts=await tx.riskFact.findMany({where:{endpointId:f.endpointId,excludedAt:null,status:{in:["open","reopened"]},
      evidences:{some:{excludedAt:null,matchedDataTypes:{has:f.dataType},matchedPaths:{has:f.jsonPath}}}},
      select:{id:true,lastSeenAt:true,status:true,evidences:{where:{excludedAt:null},select:{maskedRequestJson:true}}}});
    const excluded=change.batch&&facts.length?await tx.sensitiveField.findMany({
      where:{endpointId:f.endpointId,reviewState:"excluded",reviewBatch:change.batch},
      select:{direction:true,jsonPath:true,dataType:true}
    }):[f];
    for(const fact of facts){
      if(!fact.evidences.every(ev=>{
        const parsed=refs.safeParse(ev.maskedRequestJson);
        return parsed.success && parsed.data.fieldRefs.length>0 && parsed.data.fieldRefs.every(r=>
          excluded.some(field=>r.direction===field.direction && r.jsonPath===field.jsonPath && r.dataType===field.dataType));
      }))continue;
      const moved=await tx.riskFact.updateMany({where:{id:fact.id,status:fact.status,lastSeenAt:fact.lastSeenAt,excludedAt:null},data:{status:"observing"}});
      if(moved.count)await tx.auditLog.create({data:{actor,action:"fact.review.v1",targetType:"risk_fact",targetId:fact.id,
        detailJson:{reason:"全部关联字段已标记误识别，保留证据待复核",fieldId:f.id,before:fact.status,after:"observing"}}});
    }
  }
  // Historic visits do not link each digest to a field. Isolate them from learning, preserve the original evidence.
  if(state==="excluded"||state==="pending")await tx.apiVisit.updateMany({
    where:{endpointId:f.endpointId,sensitive:{gt:0}},data:{learnable:false,learningIssue:"field"}});
}

const refs=z.object({fieldRefs:z.array(z.object({direction:z.string(),dataType:z.string(),jsonPath:z.string()}))});
export function affectsEvidence(field:Signal,ev:{matchedDataTypes:string[];matchedPaths:string[];maskedRequestJson:unknown}){
  if(refs.safeParse(ev.maskedRequestJson).success)return matchesField(field,ev);
  // Legacy evidence only contains two independent sets. Flag possible impact without inferring a pair.
  return ev.matchedDataTypes.includes(field.dataType) && (!ev.matchedPaths.length || ev.matchedPaths.includes(field.jsonPath));
}
export function matchesField(field:Signal,ev:{matchedDataTypes:string[];matchedPaths:string[];maskedRequestJson:unknown}){
  const linked=refs.safeParse(ev.maskedRequestJson);
  if(linked.success)return linked.data.fieldRefs.some(r=>r.dataType===field.dataType && r.direction===field.direction && r.jsonPath===field.jsonPath);
  return ev.matchedDataTypes.length===1 && ev.matchedDataTypes[0]===field.dataType &&
    ev.matchedPaths.length===1 && ev.matchedPaths[0]===field.jsonPath;
}
