import { queueMark } from "@/lib/baseline-recheck";
import { createHash } from "node:crypto";
import { z } from "zod";
import { jsonError,parseJsonBody,requireAdminSession, requireReadSession } from "@/lib/api-auth";
import { apiMatch,apiScope,specSchema, type MarkSpec } from "@/lib/traffic-marks";
import prisma from "@/lib/prisma";
import type { Prisma } from "@prisma/client";

const id=z.string().min(1).max(128);
const edit=z.object({id:id.optional(),revision:z.number().int().nonnegative(),agentId:id,spec:specSchema,
  history:z.boolean(),days:z.union([z.literal(0),z.literal(7),z.literal(30)])}).strict();
const command=z.union([z.object({action:z.enum(["preview","save"]),edit,token:id.optional()}).strict(),
  z.object({action:z.enum(["disable","enable","remove"]),id,revision:z.number().int().positive()}).strict()]);
const send=(data:unknown)=>Response.json(data,{headers:{"Cache-Control":"private, no-store"}});
export async function GET(req:Request){
  const auth=await requireReadSession(req);
  if(!auth.ok)return auth.response;
  const params=new URL(req.url).searchParams;
  const page=z.coerce.number().int().min(1).max(10000).safeParse(params.get("page")||1).data;
  if(!page)return jsonError("页码无效");
  const where={agentId:params.get("agent")||undefined};
  const [agents,businesses,rows,total]=await Promise.all([
    prisma.agentNode.findMany({where:{status:"active"},select:{id:true,name:true},orderBy:{name:"asc"}}),
    prisma.businessSystem.findMany({select:{id:true,name:true},orderBy:{name:"asc"}}),
    prisma.trafficMark.findMany({where,take:12,skip:(page-1)*12,orderBy:[{updatedAt:"desc"},{id:"asc"}]}),
    prisma.trafficMark.count({where})]);
  return send({rows,total,agents,businesses});
}
async function preview(tx:Prisma.TransactionClient,a:string,s:MarkSpec){
  if(apiScope(s.scope)){
    const [r]=await tx.$queryRaw<{n:number}[]>`SELECT count(*)::int n FROM "ApiVisit" v JOIN "ApiEndpoint" e ON e.id=v."endpointId"
      JOIN "Asset" a ON a.id=e."assetId" WHERE NOT a."inventoryExcluded" AND v."agentId"=${a}
      AND v."occurredAt">now()-interval '24 hours' AND ${apiMatch(s)}`;
    return {count:r.n,unit:"近 24 小时 API 请求"};
  }
  if(s.scope==="session"){
    const [r]=await tx.$queryRaw<{n:number}[]>`SELECT count(*)::int n FROM "FlowWindow" f JOIN unnest(${s.values}::text[]) AS x
      ON f."batchId"=split_part(x,':',1) WHERE f."agentId"=${a} AND jsonb_array_length(f.rows)>split_part(x,':',2)::int`;
    return {count:r.n,unit:"指定窗口的会话"};
  }
  const [r]=await tx.$queryRaw<{n:number}[]>`SELECT count(*)::int n FROM "EgressSample" WHERE "agentId"=${a}
    AND at>now()-interval '7 days' AND CASE ${s.scope}::text
      WHEN 'process' THEN process=ANY(${s.values}::text[])
      WHEN 'domain' THEN domain=ANY(${s.values}::text[])
      ELSE remote::inet <<= ANY(${["process","domain"].includes(s.scope)?[]:s.values}::inet[])
        AND (${s.scope}::text<>'service' OR (protocol=${s.protocol??""} AND port=${s.port??0})) END`;
  return {count:r.n,unit:"近 7 天外联汇总记录，另适用于匹配的会话明细"};
}
export async function POST(req:Request){
  const auth=requireAdminSession(req);
  if(!auth.ok)return auth.response;
  if(req.headers.get("sec-fetch-site")==="cross-site"||!req.headers.get("content-type")?.startsWith("application/json"))return jsonError("请从控制台操作",403);
  const body=await parseJsonBody(req);
  if(!body.ok)return body.response;
  const d=command.safeParse(body.data).data;
  if(!d)return jsonError("请检查名称、范围、有效地址、标签及依据。网段需含前缀长度，域名请用小写");
  return prisma.$transaction(async tx=>{
    await tx.$queryRaw`SELECT 1 FROM pg_advisory_xact_lock(48151727)`;
    const key="edit" in d?d.edit:d;
    const old=key.id?await tx.trafficMark.findUnique({where:{id:key.id}}):null;
    if((key.id&&!old)||(old?.revision??0)!==key.revision)return jsonError("规则已变化，请刷新",409);
    let saved;
    if("edit" in d){
      const {spec,agentId,history,days}=d.edit;
      if(!await tx.agentNode.count({where:{id:agentId,status:"active"}})||
        spec.businessId&&!await tx.businessSystem.count({where:{id:spec.businessId}}))return jsonError("节点或业务不存在");
      if(!old&&await tx.trafficMark.count()>=300)return jsonError("请先归并或移除旧规则");
      if(spec.scope==="session"&&!history)return jsonError("单次会话只能标记已有记录");
      const token=createHash("sha256").update(JSON.stringify([auth.username,d.edit])).digest("hex");
      if(d.action==="preview")return send({...await preview(tx,agentId,spec),token});
      if(token!==d.token)return jsonError("请先预览本次修改",409);
      const data={agentId,spec,enabled:true,startsAt:history?new Date(0):new Date(),until:days?new Date(Date.now()+days*86400000):null};
      saved=old?await tx.trafficMark.update({where:{id:old.id},data:{...data,revision:{increment:1}}}):await tx.trafficMark.create({data});
    }else{
      if(!old)return jsonError("规则不存在",404);
      if(d.action==="enable"&&old.until&&old.until<=new Date())return jsonError("已到期，请编辑有效期");
      saved=d.action==="remove"?await tx.trafficMark.delete({where:{id:old.id}}):
        await tx.trafficMark.update({where:{id:old.id},data:{enabled:d.action==="enable",revision:{increment:1}}});
    }
    if(old?.enabled)await queueMark(tx,old.agentId,specSchema.parse(old.spec),old.startsAt);
    if(saved.enabled&&d.action!=="remove")await queueMark(tx,saved.agentId,specSchema.parse(saved.spec),saved.startsAt);
    await tx.auditLog.create({data:{actor:auth.username,action:"traffic.mark."+d.action,targetType:"traffic_mark",targetId:saved.id,
      detailJson:JSON.parse(JSON.stringify({before:old,after:d.action==="remove"?null:saved}))}});
    return send({ok:true,id:saved.id});
  },{timeout:12000});
}
