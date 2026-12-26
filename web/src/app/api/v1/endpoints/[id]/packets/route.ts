import { evidenceSummaries } from "@/lib/evidence-summary";
import {missingPacketState} from "@/lib/packet-state";
import {z} from "zod";
import type {Prisma} from "@prisma/client";
import {requireAdminSession, requireReadSession,jsonError,parseJsonBody} from "@/lib/api-auth";
import {apiPeers} from "@/lib/api-routing";
import {desiredPolicy} from "@/lib/agent-policy";
import {reportingPolicy,reportingCatalog} from "@/lib/agent-reporting";
import {fields,requestHeaders,validBusinessValue} from "@/lib/business-evidence";
import {mobileNumber,phoneStatsSchema} from "@/lib/bulk-evidence";
import {decryptRawPayload,type EphemeralRawPayload} from "@/lib/ephemeral-vault";
import {ELIGIBLE_FACT_WHERE,RISK_EVIDENCE_WHERE} from "@/lib/fact-eligibility";
import {sanitizeRequestBodyPreview} from "@/lib/request-packet";
import {displayPacket,packetAgent,packetScope,riskPacket} from "@/lib/risk-packet";
import prisma from "@/lib/prisma";

type Context={params:Promise<{id:string}>};
const query=z.object({evidenceId:z.string().min(1).max(128).optional(),page:z.coerce.number().int().min(1).max(100000).default(1),
  pageSize:z.coerce.number().int().min(1).max(50).default(8),
  otherThan:z.string().min(1).max(100).optional(),linked:z.literal("1").optional(),view:z.enum(["packets","samples","evidence","visits"]).optional()});
const send=(data:unknown)=>Response.json(data,{headers:{"Cache-Control":"private, no-store"}});
async function scope(id:string){
  const endpoint=await prisma.apiEndpoint.findFirst({where:{id,asset:{inventoryExcluded:false}},select:{assetId:true}});
  if(!endpoint)return;
  const endpointId={in:await apiPeers(prisma,id)};
  const evidence:Prisma.FactEvidenceWhereInput={...RISK_EVIDENCE_WHERE,
    fact:{...ELIGIBLE_FACT_WHERE,assetId:endpoint.assetId,endpointId,source:{in:["passive_traffic","both"]}}};
  return {endpointId,evidence};
}
function summary(meta:Prisma.JsonValue){
  if(!meta||typeof meta!=="object"||Array.isArray(meta))return {};
  const names=(value:Prisma.JsonValue|undefined)=>Array.isArray(value)?value.filter(k=>typeof k==="string"&&/^[\w.-]{1,80}$/.test(k)).slice(0,100):[];
  return {headerKeys:names(meta.headerKeys),queryKeys:names(meta.queryKeys),
    bodyPreview:sanitizeRequestBodyPreview(meta.bodyPreview)};
}
export async function GET(req:Request,context:Context){
  const auth=await requireReadSession(req);
  if(!auth.ok)return auth.response;
  const params=query.safeParse(Object.fromEntries(new URL(req.url).searchParams)).data;
  if(!params)return jsonError("请检查分页和查看方式");
  const group=await scope((await context.params).id);
  if(!group)return jsonError("接口不可用",404);
  if(params.evidenceId){
    const ev=await prisma.factEvidence.findFirst({where:{...group.evidence,id:params.evidenceId},select:{maskedRequestJson:true}});
    if(!ev)return jsonError("证据不可用",404);
    return send({request:summary(ev.maskedRequestJson)});
  }
  const visits:Prisma.ApiVisitWhereInput={endpointId:group.endpointId};
  const packets:Prisma.FactEvidenceWhereInput={...group.evidence,maskedRequestJson:{path:["businessSnapshot"],equals:true},
    vault:{is:{OR:[{expiresAt:null},{expiresAt:{gt:new Date()}}]}}};
  const samples:Prisma.EndpointSampleWhereInput={endpointId:group.endpointId,ciphertext:{not:null},expiresAt:{gt:new Date()},
    OR:[{id:{startsWith:"err5xx_"},agent:{status:"active"}},{id:{startsWith:"visit_"},agent:{status:"active"}},{id:{startsWith:"sample_"},agent:{samplePackets:true,status:"active"}}]};
  if(params.otherThan){
    if(params.view!=="samples")return jsonError("仅普通采样支持风险对照");
    const evidence=await prisma.factEvidence.findMany({where:{...group.evidence,factId:params.otherThan},
      select:{visitId:true,occurredAt:true}});
    if(!evidence.length)return jsonError("没有可对照的风险证据",404);
    // Older samples may lack a visit ID. Never offer a matching timestamp as a different request.
    samples.OR=[{visitId:null},{visitId:{notIn:evidence.flatMap(e=>e.visitId?[e.visitId]:[])}}];
    samples.occurredAt={notIn:evidence.map(e=>e.occurredAt)};
  }
  const paired:Prisma.FactEvidenceWhereInput={...packets,AND:{maskedRequestJson:{path:["packetSnapshot"],equals:true}}};
  const [available,total,requests,sampled]=await Promise.all([prisma.factEvidence.count({where:packets}),
    prisma.factEvidence.count({where:group.evidence}),prisma.apiVisit.count({where:visits}),prisma.endpointSample.count({where:samples})]);
  const counts={samples:sampled,packets:available,evidence:total,visits:requests};
  const view=params.view??(available?"packets":sampled?"samples":total?"evidence":"visits");
  let filtered=counts[view];
  if(view==="visits" && params.linked){
    const [ordinary,risk]=await Promise.all([
      prisma.endpointSample.findMany({where:{...samples,visitId:{not:null}},select:{visitId:true}}),
      prisma.factEvidence.findMany({where:{...paired,visitId:{not:null}},select:{visitId:true},distinct:["visitId"]}),
    ]);
    visits.id={in:[...ordinary,...risk].flatMap(v=>v.visitId?[v.visitId]:[])};
    filtered=await prisma.apiVisit.count({where:visits});
  }
  const take=params.pageSize,page=Math.min(params.page,Math.max(1,Math.ceil(filtered/take))),skip=(page-1)*take;
  const orderBy=[{occurredAt:"desc"},{id:"desc"}] as const;
  const base={view,counts,page,pageSize:take};
  if(view==="samples"){
    const items=await prisma.endpointSample.findMany({where:samples,take,skip,orderBy:[...orderBy],
      select:{id:true,occurredAt:true,httpStatus:true,authType:true,passwordCheck:true,expiresAt:true,
        agent:{select:{name:true}},endpoint:{select:{observedPort:true}}}});
    return send({...base,rows:items.map(item=>{
      const is5xx=item.id.startsWith("err5xx_");
      const isVisit=item.id.startsWith("visit_");
      const fullRaw=is5xx||isVisit;
      return {...item,state:"packet",rule:is5xx?"5xx 完整报文":isVisit?"明文报文":"普通采样",...(fullRaw&&{fullRaw:true})};
    })});
  }
  if(view==="visits"){
    const rows=await prisma.apiVisit.findMany({where:visits,take,skip,orderBy:[...orderBy],
      select:{id:true,occurredAt:true,httpStatus:true,bytes:true,incomplete:true,sensitive:true,passwordCheck:true,
        trafficClass:true,observedBy:true,backendPath:true,backendPort:true,endpoint:{select:{observedPort:true}}}});
    const visitId={in:rows.map(r=>r.id)};
    const [ordinary,risk]=await Promise.all([
      prisma.endpointSample.findMany({where:{...samples,visitId},select:{id:true,visitId:true,expiresAt:true,authType:true,agent:{select:{name:true}}}}),
      prisma.factEvidence.findMany({where:{...paired,visitId},
        select:{id:true,visitId:true,authType:true,agent:{select:{name:true}},vault:{select:{expiresAt:true}}},orderBy:{id:"asc"}})
    ]);
    const links=new Map<string|null,{id:string;expiresAt:Date|null;rule:string;authType:string;agent:{name:string}|null;fullRaw?:boolean}>(
      ordinary.filter(s=>s.id.startsWith("sample_")).map(s=>[s.visitId,{id:s.id,agent:s.agent,authType:s.authType,expiresAt:s.expiresAt,rule:"普通采样"}])
    );
    for(const ev of risk)if(ev.vault)links.set(ev.visitId,{id:ev.id,agent:ev.agent,authType:ev.authType,expiresAt:ev.vault.expiresAt,rule:"风险证据"});
    for(const s of ordinary)if(s.id.startsWith("visit_"))links.set(s.visitId,{id:s.id,agent:s.agent,authType:s.authType,expiresAt:s.expiresAt,rule:"明文报文",fullRaw:true});
    for(const s of ordinary)if(s.id.startsWith("err5xx_"))links.set(s.visitId,{id:s.id,agent:s.agent,authType:s.authType,expiresAt:s.expiresAt,rule:"5xx 完整报文",fullRaw:true});
    return send({...base,filtered,linked:!!params.linked,rows:rows.map(row=>({...row,link:links.get(row.id)}))});
  }
  const items=await prisma.factEvidence.findMany({where:view==="packets"?packets:group.evidence,take,skip,orderBy:[...orderBy],
    select:{id:true,occurredAt:true,httpStatus:true,authType:true,
      agent:{select:{name:true}},vault:{select:{expiresAt:true}},
      fact:{select:{rule:{select:{name:true}},endpoint:{select:{observedPort:true}}}}}});
  const summaries=await evidenceSummaries(items.map(item=>item.id));
  return send({...base,rows:items.map(({vault,fact,...row})=>{
    const {meta={},hasSummary}=summaries.get(row.id)??{};
    const snapshot=meta&&typeof meta==="object"&&!Array.isArray(meta)&&meta.businessSnapshot===true;
    const state=!snapshot||!vault||vault.expiresAt&&+vault.expiresAt<=Date.now()
      ?missingPacketState(meta,vault?.expiresAt,hasSummary):
      meta.packetSnapshot===true?"packet":"fields";
    const passwordCheck=meta&&typeof meta==="object"&&!Array.isArray(meta)&&typeof meta.passwordCheck==="string"?meta.passwordCheck:null;
    return {...row,state,passwordCheck,endpoint:fact.endpoint,rule:fact.rule.name,expiresAt:vault?.expiresAt};
  })});
}

const action=z.object({externalEvidenceId:z.string().min(1).max(100).optional(),evidenceId:z.string().regex(/^[a-zA-Z0-9_-]{1,100}$/),mode:z.enum(["masked","business","personal","raw"])}).strict();

const CREDENTIAL_HEADER_RE=/^(authorization|proxy-authorization|cookie|set-cookie|x-api-key|x-auth-token|x-access-token|token)$/i;
function maskedRaw5xx(raw:EphemeralRawPayload,status:number):EphemeralRawPayload{
  const maskHeaders=(headers?:Record<string,string>)=>{
    if(!headers)return undefined;
    return Object.fromEntries(Object.entries(headers).map(([k,v])=>[k,CREDENTIAL_HEADER_RE.test(k)?"[已遮蔽]":v]));
  };
  return {
    requestLine:raw.requestLine?raw.requestLine.split("?",1)[0]+(raw.requestLine.includes("?")?"?[已遮蔽]":""):undefined,
    requestHeaders:maskHeaders(raw.requestHeaders),
    requestBody:raw.requestBody?"[已遮蔽，点击「查看完整正文」查看原始请求正文]":undefined,
    responseStatus:raw.responseStatus||status,
    responseHeaders:maskHeaders(raw.responseHeaders),
    responseBody:raw.responseBody?"[已遮蔽，点击「查看完整正文」查看原始响应正文]":undefined,
    truncated:raw.truncated,
  };
}

// Rebuild the response from validated fields. Never return a stored snippet or a credential value.
function allowedDetail(path:string,value:string|number|boolean){
  if(validBusinessValue(path,value))return true;
  if(/password|passwd|pwd|token|cookie|session|secret|auth|key|credential|otp|signature|openid|unionid|密码|口令|密钥|验证码/i.test(path))return false;
  const key=path.split(".").pop()?.replace(/[_-]/g,"")??"";
  if(/^(?:mobile|mobilephone|phonenumber|phone|tel|telephone|手机号|联系电话)$/i.test(key))
    return !!mobileNumber(value);
  if(/^(?:idcard|idcardno|idcardnumber|identityno|identitycard|身份证号|身份证号码)$/i.test(key))
    return typeof value==="string"&&/^\d{17}[\dxX]$/.test(value);
  if(/^(?:orderid|orderno|productid|recordid|itemid|businessid|categoryid|totalprice|amount|price|quantity)$/i.test(key))
    return /^[A-Za-z0-9-]{1,24}$/.test(String(value));
  return false;
}
const fieldRefs=z.array(z.object({direction:z.string(),dataType:z.string(),jsonPath:z.string().max(512)}));
function responsePhonePaths(meta:Prisma.JsonObject) {
  if(meta.fieldRefs!==undefined){
    const refs=fieldRefs.safeParse(meta.fieldRefs);
    return new Set(refs.data?.filter(f=>f.direction==="response_body" && f.dataType==="cn_phone").map(f=>f.jsonPath));
  }
  // Behavior evidence stores response-only phone statistics instead of field references.
  return new Set(phoneStatsSchema.safeParse(meta.phoneStats).data?.paths);
}
function projection(raw:EphemeralRawPayload,packet:boolean,mode:z.infer<typeof action>["mode"],host:string,status:number,meta:Prisma.JsonObject){
  if(mode==="raw"){
    if(status<500||status>599)return;
    if(packet){
      if(!raw.maskedOnly||!raw.requestHeaders)return;
      const {host:stored,...headers}=raw.requestHeaders;
      if(stored!==host)return;
      const data=riskPacket.safeParse({requestHeaders:headers,responseHeaders:raw.responseHeaders??{},
        queryString:raw.queryString,requestBody:raw.requestBody,responseBody:raw.responseBody,truncated:raw.truncated}).data;
      if(!data)return;
      return {...data,requestHeaders:{host,...headers},responseStatus:status};
    }
    if(raw.maskedOnly)return;
    return {...raw,responseStatus:raw.responseStatus||status};
  }
  if(packet){
    if(!raw.maskedOnly||!raw.requestHeaders)return;
    const {host:stored,...headers}=raw.requestHeaders;
    if(stored!==host)return;
    const data=riskPacket.safeParse({requestHeaders:headers,responseHeaders:raw.responseHeaders??{},
      queryString:raw.queryString,requestBody:raw.requestBody,responseBody:raw.responseBody,truncated:raw.truncated}).data;
    if(!data)return;
    return displayPacket({...data,requestHeaders:{host,...headers},maskedOnly:true,responseStatus:status},
      mode==="personal"?allowedDetail:mode==="business"?validBusinessValue:undefined,
      mode==="personal"?responsePhonePaths(meta):undefined);
  }
  if(raw.maskedOnly||mode!=="business")return;
  const body=(s?:string)=>s?JSON.stringify(fields.parse(JSON.parse(s))):undefined;
  return {requestBody:body(raw.requestBody),responseBody:body(raw.responseBody),responseStatus:status,
    requestHeaders:requestHeaders.optional().parse(raw.requestHeaders)};
}

export async function POST(req:Request,context:Context){
  const auth=requireAdminSession(req);
  if(!auth.ok)return auth.response;
  if(req.headers.get("sec-fetch-site")==="cross-site"||!/^application\/json(;|$)/i.test(req.headers.get("content-type")??""))
    return jsonError("仅接受控制台请求",403);
  const body=await parseJsonBody(req);
  if(!body.ok)return body.response;
  const input=action.safeParse(body.data).data;
  if(!input)return jsonError("请选择单条报文");
  const {id}=await context.params,group=await scope(id);
  if(!group)return jsonError("接口不可用",404);
  const origin=input.externalEvidenceId?await prisma.factEvidence.findFirst({
    where:{...RISK_EVIDENCE_WHERE,id:input.externalEvidenceId,
      fact:{...ELIGIBLE_FACT_WHERE,endpointId:id,source:"external"}},
    select:{visitId:true,id:true,maskedRequestJson:true},
  }):null;
  if(input.externalEvidenceId && (!origin?.visitId ||
    (origin.id!==input.evidenceId && origin.maskedRequestJson && typeof origin.maskedRequestJson==="object" &&
    "businessSnapshot" in origin.maskedRequestJson)))return jsonError("本次访问没有可关联的报文",404);
  const err5xx=input.evidenceId.startsWith("err5xx_");
  const visitRaw=input.evidenceId.startsWith("visit_");
  const fullRawSample=err5xx||visitRaw;
  const sample=input.evidenceId.startsWith("sample_");
  const agentFields={id:true,status:true,mode:true,collectionPolicy:true} as const;
  const record=(sample||fullRawSample)?await prisma.endpointSample.findFirst({where:{id:input.evidenceId,endpointId:origin?id:group.endpointId,...(origin&&{visitId:origin.visitId}),
    ...(sample?{agent:{samplePackets:true},endpoint:{asset:{inventoryExcluded:false,exposure:{not:"internal"}}}}:{endpoint:{asset:{inventoryExcluded:false}}})},
    select:{id:true,endpointId:true,httpStatus:true,iv:true,authTag:true,ciphertext:true,expiresAt:true,agent:{select:agentFields},
      endpoint:{select:{asset:{select:{host:true}},normalizedPath:true,observedPort:true}}}}):null;
  const ev=(sample||fullRawSample)?record&&{id:record.id,agent:record.agent,httpStatus:record.httpStatus,maskedRequestJson:fullRawSample?{fullRaw5xx:true}:{packetSnapshot:true},
    vault:record.iv&&record.authTag&&record.ciphertext?{iv:record.iv,authTag:record.authTag,ciphertext:record.ciphertext,expiresAt:record.expiresAt}:null,
    fact:{endpointId:record.endpointId,asset:record.endpoint.asset,endpoint:record.endpoint}}:await prisma.factEvidence.findFirst({where:{...group.evidence,id:input.evidenceId,
    ...(origin&&{visitId:origin.visitId,fact:{...ELIGIBLE_FACT_WHERE,endpointId:id,source:{in:["passive_traffic","both","external"]}},
      AND:{maskedRequestJson:{path:["packetSnapshot"],equals:true}}}),
    maskedRequestJson:{path:["businessSnapshot"],equals:true}},select:{
    id:true,httpStatus:true,maskedRequestJson:true,vault:true,agent:{select:agentFields},
    fact:{select:{endpointId:true,asset:{select:{host:true}},endpoint:{select:{normalizedPath:true,observedPort:true}}}}}});
  const vault=ev?.vault;
  if(!ev||!vault||(vault.expiresAt&&+vault.expiresAt<=Date.now()))return jsonError("快照不存在、已过期或已销毁",404);
  const agent=ev.agent,meta=ev.maskedRequestJson;
  if(fullRawSample){
    if(!agent||agent.status!=="active")return jsonError("当前节点未授权查看报文",403);
    if(input.mode!=="raw"&&input.mode!=="masked")return jsonError("快照格式不支持此查看方式",422);
    let result:EphemeralRawPayload;
    try{
      const decrypted=decryptRawPayload(vault);
      result=input.mode==="raw"
        ?{...decrypted,maskedOnly:undefined,responseStatus:decrypted.responseStatus||ev.httpStatus||200}
        :maskedRaw5xx(decrypted,ev.httpStatus||200);
    }catch{
      return jsonError("快照无法解密或校验失败",422);
    }
    await prisma.auditLog.create({data:{actor:auth.username,action:"endpoint.packet."+input.mode,
      targetType:"endpoint_sample",targetId:ev.id,detailJson:{endpointId:ev.fact.endpointId,agentId:agent.id,httpStatus:ev.httpStatus,...(origin&&{externalEvidenceId:origin.id})}}});
    if(vault.expiresAt&&+vault.expiresAt<=Date.now())return jsonError("快照已过期",404);
    return send({packet:result,expiresAt:vault.expiresAt,request:{},fullRaw:true});
  }
  if(!agent||agent.status!=="active"||agent.mode!=="unified"||!desiredPolicy(agent.collectionPolicy).network||
    !process.env.OCULA_VAULT_KEY?.trim()||!meta||typeof meta!=="object"||Array.isArray(meta))
    return jsonError("当前节点未授权查看报文",403);
  const packet=meta.packetSnapshot===true,{asset,endpoint}=ev.fact;
  const policy=await reportingPolicy(prisma,agent.collectionPolicy);
  if(packet){
    const rules=policy?(policy.packets?policy.scopes:[]):packetAgent(agent.id)?
      (await reportingCatalog(prisma)).flatMap(o=>o.scopes):[];
    if(!packetScope(rules,asset.host,endpoint.normalizedPath,endpoint.observedPort))return jsonError("该接口不在当前报文授权范围",403);
  }else if(policy&&!policy.packets)return jsonError("该节点已关闭报文授权",403);
  let result;
  try{
    result=projection(decryptRawPayload(vault),packet,input.mode,asset.host,ev.httpStatus,meta);
  }catch{
    return jsonError("快照无法解密或校验失败",422);
  }
  if(!result)return jsonError("快照格式不支持此查看方式",422);
  await prisma.auditLog.create({data:{actor:auth.username,action:"endpoint.packet."+input.mode,
    targetType:sample?"endpoint_sample":"fact_evidence",targetId:ev.id,detailJson:{endpointId:ev.fact.endpointId,agentId:agent.id,...(origin&&{externalEvidenceId:origin.id})}}});
  if(vault.expiresAt&&+vault.expiresAt<=Date.now())return jsonError("快照已过期",404);
  return send({packet:result,expiresAt:vault.expiresAt,request:summary(meta)});
}
