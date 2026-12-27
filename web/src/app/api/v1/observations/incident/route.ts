import { createHash } from "node:crypto";
import { z } from "zod";
import { jsonError,parseJsonBody,requireAdminSession } from "@/lib/api-auth";
import { initialDispatch } from "@/lib/incident-scheduler";
import {observationTitle} from "@/lib/review-signals";
import { riskNames } from "@/lib/traffic-class";
import prisma from "@/lib/prisma";

const id=z.string().min(1).max(128);
export async function POST(req:Request){
  const auth=requireAdminSession(req);
  if(!auth.ok)return auth.response;
  if(req.headers.get("sec-fetch-site")==="cross-site"||!req.headers.get("content-type")?.startsWith("application/json"))return jsonError("请从控制台操作",403);
  const body=await parseJsonBody(req);
  if(!body.ok)return body.response;
  const d=z.object({id,businessId:id,note:z.string().trim().min(1).max(240),lastAt:z.string().datetime()}).strict().safeParse(body.data).data;
  if(!d)return jsonError("请选定负责业务并填写处置依据");
  return prisma.$transaction(async tx=>{
    await tx.$queryRaw`SELECT 1 FROM pg_advisory_xact_lock(48151726)`;
    const existing=await tx.incidentSignal.findFirst({where:{kind:"observation",sourceId:d.id}});
    if(existing)return Response.json({id:existing.incidentId});
    const b=await tx.businessSystem.findUnique({where:{id:d.businessId}});
    const r=await tx.observationRisk.findUnique({where:{id:d.id}});
    if(!b||!r||!["open","confirmed"].includes(r.status)||r.lastAt.toISOString()!==d.lastAt)
      return jsonError("线索已变化，请刷新并重新核实",409);
    const at=new Date();
    const changed=await tx.observationRisk.updateMany({where:{id:d.id,status:r.status,lastAt:r.lastAt},
      data:{status:"confirmed",note:d.note,key:"incident:"+d.id}});
    if(!changed.count)return jsonError("处置状态已变化",409);
    const kind="observation";
    const dispatch=await initialDispatch(tx,b.id,b.owner,[{kind}],at);
    const fingerprint=createHash("sha256").update(JSON.stringify([r.kind,r.agentId,r.subject])).digest("hex");
    // A reviewed observation is a snapshot. Recovery still requires fresh monitoring evidence.
    const item=await tx.incident.create({data:{businessId:b.id,businessName:b.name,owner:b.owner,importance:b.importance,
      ...dispatch.fields,openedAt:r.firstAt,lastSeenAt:r.lastAt,endedAt:at,
      signals:{create:{kind,sourceId:r.id,fingerprint,title:r.kind==="reading"?"敏感数据行为":observationTitle(r.kind),
        detail:r.codes.map(c=>riskNames[c]??c).join("、")+" · "+d.note,severity:"medium",endpoints:[],
        observedAt:r.lastAt,openedAt:r.firstAt,lastSeenAt:r.lastAt,endedAt:at}}}});
    await tx.auditLog.create({data:{actor:auth.username,action:"observations.incident",targetType:"observation",targetId:r.id,
      detailJson:{incidentId:item.id,businessId:b.id,before:r.status,note:d.note}}});
    await dispatch.notify(item);
    return Response.json({id:item.id});
  });
}
