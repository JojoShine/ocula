import { randomBytes } from "node:crypto";
import { z } from "zod";
import { jsonError, requireAdminSession, requireReadSession } from "@/lib/api-auth";
import { extractBearerToken, hashAgentToken } from "@/lib/auth";
import { day } from "@/lib/baseline-rules";
import { identityReport } from "@/lib/identity";
import prisma from "@/lib/prisma";

const id=z.string().regex(/^[\w-]{1,100}$/);
const label=z.string().trim().regex(/^[\p{L}\p{N} _·（）()-]{1,48}$/u);
const reference=z.string().regex(/^[\p{L}\p{N}_-]{1,48}$/u).refine(v=>!/^ocula_|^act_|^eyJ|^[A-Za-z0-9_-]{40,}$/i.test(v));
const query=z.object({assetId:id,page:z.coerce.number().int().min(1).max(100000).default(1),
  q:z.string().trim().max(80).default(""),view:z.enum(["all","known","anonymous","attention","history"]).default("all")});
const record=z.object({
  agentId:id,actor:z.string().regex(/^act_[0-9a-f]{20}$/),subject:reference,evidence:reference,
  organization:label.optional().default("未提供"),department:label.optional().default("未提供"),position:label.optional().default("未提供"),
  startsAt:z.string().datetime({offset:true}),expiresAt:z.string().datetime({offset:true}),
  allowed:z.array(id).max(100).default([]),denied:z.array(id).max(100).default([])
}).strict();
const action=z.discriminatedUnion("action",[
  z.object({action:z.literal("create"),issuer:label,kind:z.enum(["sso","business"])}).strict(),
  z.object({action:z.literal("rotate"),sourceId:id}).strict(),
  z.object({action:z.literal("disable"),sourceId:id}).strict(),
  z.object({action:z.literal("bind"),sourceId:id,records:z.array(record).min(1).max(100)}).strict(),
  z.object({action:z.literal("revoke"),sourceId:id,evidence:reference}).strict()
]);
const send=(data:unknown)=>Response.json(data,{headers:{"Cache-Control":"private, no-store"}});
export async function GET(req:Request){
  const auth=await requireReadSession(req);
  if(!auth.ok)return auth.response;
  const q=query.safeParse(Object.fromEntries(new URL(req.url).searchParams)).data;
  if(!q)return jsonError("请检查资产和筛选条件");
  const result=await identityReport(q);
  return result?send(result):jsonError("资产不可用",404);
}

async function body(req:Request){
  const reader=req.body?.getReader();
  if(!reader)return;
  const decoder=new TextDecoder();
  let value="",size=0;
  for(;;){
    const {value:chunk,done}=await reader.read();
    if(done)break;
    if((size+=chunk.length)>262144){await reader.cancel();return;}
    value+=decoder.decode(chunk,{stream:true});
  }
  try{return action.safeParse(JSON.parse(value+decoder.decode())).data;}
  catch(e){if(!(e instanceof SyntaxError))throw e;}
}

export async function POST(req:Request){
  const auth=requireAdminSession(req);
  const bearer=extractBearerToken(req.headers.get("authorization"));
  const hash=bearer&&/^ocula_ids_[a-f0-9]{64}$/.test(bearer)?hashAgentToken(bearer):null;
  if(!auth.ok&&!hash)return auth.response;
  if(req.headers.get("sec-fetch-site")==="cross-site"||!/^application\/json(;|$)/i.test(req.headers.get("content-type")??""))
    return jsonError("仅接受同源控制台或认证服务的 JSON 请求",403);
  const assetId=id.safeParse(new URL(req.url).searchParams.get("assetId")).data;
  const v=await body(req);
  if(!v||!assetId)return jsonError("请检查来源、证据编号、有效期和指纹格式。每批最多 100 条、256 KiB，禁止提交原始凭据");
  if(!auth.ok){
    if(v.action!=="bind"&&v.action!=="revoke")return auth.response;
    if(!await prisma.identitySource.findFirst({where:{id:v.sourceId,assetId,tokenHash:hash,tokenUntil:{gt:new Date()}},select:{id:true}}))return auth.response;
  }
  return prisma.$transaction(async tx=>{
    // Serialize interval checks across issuers, including concurrent key rotation.
    const assets=await tx.$queryRaw<{id:string}[]>`SELECT id FROM "Asset" WHERE id=${assetId} AND NOT "inventoryExcluded" FOR UPDATE`;
    if(!assets.length)return jsonError("资产不可用",404);
    const now=new Date();
    const audit=async(sourceId:string,ids:string[]=[])=>tx.auditLog.create({data:{
      actor:auth.ok?auth.username:"identity:"+sourceId,action:"identity."+v.action,
      targetType:"identity",targetId:assetId,detailJson:{sourceId,ids}}});
    if(v.action==="create"){
      if(await tx.identitySource.findFirst({where:{assetId,issuer:v.issuer}}))return jsonError("来源已存在",409);
      const source=await tx.identitySource.create({data:{assetId,issuer:v.issuer,kind:v.kind}});
      await audit(source.id);
      return send({sourceId:source.id});
    }
    const sourceId=v.sourceId;
    const source=await tx.identitySource.findFirst({where:{id:sourceId,assetId}});
    if(!source)return jsonError("来源不存在",404);
    if(!auth.ok&&(hash!==source.tokenHash||!source.tokenUntil||source.tokenUntil<=now))return auth.response;
    if(v.action==="rotate"||v.action==="disable"){
      const token=v.action==="rotate"?"ocula_ids_"+randomBytes(32).toString("hex"):null;
      const tokenUntil=token?new Date(+now+90*day):null;
      await tx.identitySource.update({where:{id:sourceId},data:{tokenHash:token?hashAgentToken(token):null,tokenUntil}});
      await audit(sourceId);
      return send({token,tokenUntil});
    }
    if(v.action==="revoke"){
      const binding=await tx.identityBinding.findFirst({where:{sourceId,evidence:v.evidence,...(!auth.ok&&{channel:"push"})}});
      if(!binding)return jsonError("未找到可撤销的映射",404);
      if(!binding.revokedAt){
        await tx.identityBinding.update({where:{id:binding.id},data:{revokedAt:now}});
        await audit(sourceId,[binding.id]);
      }
      return send({revoked:true});
    }
    const rows=v.records.map(r=>({...r,startsAt:new Date(r.startsAt),expiresAt:new Date(r.expiresAt),
      channel:auth.ok?"admin":"push",sourceId}));
    const agents=new Set(rows.map(r=>r.agentId)),businesses=new Set(rows.flatMap(r=>[...r.allowed,...r.denied]));
    if(await tx.agentNode.count({where:{id:{in:[...agents]},status:"active"}})!==agents.size||
      (businesses.size&&await tx.businessSystem.count({where:{id:{in:[...businesses]}}})!==businesses.size))
      return jsonError("采集节点不可用或业务编号不存在");
    const existing=await tx.identityBinding.findMany({where:{source:{assetId},OR:[
      {sourceId,evidence:{in:rows.map(r=>r.evidence)}},
      {actor:{in:rows.map(r=>r.actor)},agentId:{in:[...agents]},revokedAt:null,expiresAt:{gt:new Date(+now-31*day)}}]}});
    const pending:typeof rows=[];
    for(const r of rows){
      if(r.allowed.some(b=>r.denied.includes(b))||r.startsAt>=r.expiresAt||+r.expiresAt-+r.startsAt>90*day||
        +r.startsAt<+now-31*day||+r.startsAt>+now+day)return jsonError("有效期上限 90 天，起始时间限过去 31 天至明天，授权不能冲突");
      const prior=[...existing,...pending];
      const same=prior.find(b=>b.sourceId===sourceId&&b.evidence===r.evidence);
      if(same){
        if(("revokedAt" in same&&same.revokedAt)||Object.entries(r).some(([k,val])=>JSON.stringify(Reflect.get(same,k))!==JSON.stringify(val)))
          return jsonError("证据编号已使用或已撤销",409);
        continue;
      }
      if(prior.some(b=>b.agentId===r.agentId&&b.actor===r.actor&&b.expiresAt>r.startsAt&&b.startsAt<r.expiresAt))
        return jsonError("同一节点的指纹在该时间已有映射，请先复核",409);
      pending.push(r);
    }
    if(pending.length){
      const created=await tx.identityBinding.createManyAndReturn({data:pending,select:{id:true}});
      await audit(sourceId,created.map(r=>r.id));
    }
    return send({added:pending.length,duplicates:rows.length-pending.length});
  });
}
