import { versionState } from "@/lib/agent-management";
import { createHash,randomUUID } from "node:crypto";
import { z } from "zod";
import { Prisma } from "@prisma/client";
import { NextResponse } from "next/server";
import prisma from "@/lib/prisma";
import { desiredPolicy, portPolicy } from "@/lib/agent-policy";
import { approval,detectorStatus,reportingCatalog,reportingConfig,reportingInput,reportingStats } from "@/lib/agent-reporting";
import { jsonError,parseJsonBody,requireAdminSession, requireReadSession,writeAuditLog } from "@/lib/api-auth";
import { packetAgent } from "@/lib/risk-packet";

type Context={params:Promise<{id:string}>};
async function settings(id:string){
  const node=await prisma.agentNode.findFirst({where:{id,status:"active",mode:"unified"},
    select:{statsJson:true,collectionPolicy:true,samplePackets:true,version:true}});
  if(!node)return;
  const options=await reportingCatalog(prisma);
  const fingerprint=createHash("sha256").update(JSON.stringify(options)).digest("hex");
  const saved=reportingConfig(node.collectionPolicy);
  const heartbeat=reportingStats.safeParse(node.statsJson).data;
  const stats=heartbeat?.reporting;
  const network=desiredPolicy(node.collectionPolicy).network;
  const vault=!!process.env.OCULA_VAULT_KEY?.trim();
  const fresh=heartbeat && Date.now()-heartbeat.statsReceivedAt<120000;
  const blocked=!stats?"需升级至统一 Agent 0.4.8 并等待首次心跳":!stats.https?"节点必须通过 HTTPS 上报":
    !fresh?"等待节点上线":!network?"请先开启并保存 HTTP 旁路":!vault?"请先在 Web 配置 OCULA_VAULT_KEY":"";
  const changed=!!saved && (saved.passive||saved.packets) && saved.fingerprint!==approval(options,saved.businessIds)?.fingerprint;
  const draft={passive:saved?.passive??false,packets:saved?.packets??false,businessIds:saved?.businessIds??[],
    revision:saved?.revision??"",fingerprint};
  const legacy=!saved && (packetAgent(id)||!!process.env.OCULA_PASSIVE_AGENT_IDS?.split(",").includes(id));
  const samplingReady=!blocked&&!changed&&(saved?saved.packets:packetAgent(id))&&
    (z.object({platform:z.literal("windows"),flowActive:z.boolean()}).safeParse(node.statsJson).success || ["已是当前版本","高于安装包"].includes(versionState(node.version,"0.5.5")));
  return {node,view:{draft,options,stats,blocked,legacy,changed,samplingReady,samplePackets:node.samplePackets}};
}
export async function GET(req:Request,{params}:Context){
  const auth=await requireReadSession(req);
  if(!auth.ok)return auth.response;
  const result=await settings((await params).id);
  if(!result)return jsonError("请选择有效的统一 Agent",409);
  return NextResponse.json({...result.view,engines:await detectorStatus()},{headers:{"Cache-Control":"no-store"}});
}
export type ReportingView=NonNullable<Awaited<ReturnType<typeof settings>>>["view"] & {engines:Awaited<ReturnType<typeof detectorStatus>>};

export async function PATCH(req:Request,{params}:Context){
  const auth=requireAdminSession(req);
  if(!auth.ok)return auth.response;
  if(!["same-origin","none",null].includes(req.headers.get("sec-fetch-site")) ||
    !req.headers.get("content-type")?.startsWith("application/json"))return jsonError("请从管理控制台操作",403);
  const body=await parseJsonBody(req);
  if(!body.ok)return body.response;
  const sample=z.object({samplePackets:z.boolean()}).strict().safeParse(body.data).data;
  if(sample){
    const {id}=await params;
    const result=await settings(id);
    if(!result||sample.samplePackets&&!result.view.samplingReady)return jsonError("请确认节点版本、上报状态和报文范围",409);
    return prisma.$transaction(async tx=>{
      const update=await tx.agentNode.updateMany({where:{id,status:"active",mode:"unified",
        collectionPolicy:{equals:result.node.collectionPolicy??Prisma.DbNull}},data:sample});
      if(!update.count)return jsonError("配置已变化，请刷新",409);
      await tx.auditLog.create({data:{actor:auth.username,action:"agent.samples",targetType:"agent",targetId:id,detailJson:sample}});
      return NextResponse.json(sample);
    });
  }
  const input=reportingInput.safeParse(body.data);
  if(!input.success)return jsonError("报文授权参数无效",400);
  const {id}=await params;
  const result=await settings(id);
  if(!result)return jsonError("请选择有效的统一 Agent",409);
  const {node,view}=result;
  const {passive,packets,businessIds,revision,fingerprint}=input.data;
  const enabled=passive||packets;
  if(view.blocked && (enabled||!view.draft.revision))return jsonError(view.blocked,409);
  if(view.draft.revision!==revision || (enabled && view.draft.fingerprint!==fingerprint))return jsonError("授权或业务规则已变更，请刷新后重新确认",409);
  const approved=approval(view.options,businessIds);
  if(enabled && !approved)return jsonError("请选择具有准确主机和路径前缀的业务，最多 128 条有效规则",400);
  const reporting={passive,packets,businessIds:enabled?businessIds:[],revision:randomUUID(),fingerprint:enabled?approved!.fingerprint:""};
  const updated=await prisma.agentNode.updateMany({where:{id,mode:"unified",status:"active",
    collectionPolicy:{equals:node.collectionPolicy??Prisma.DbNull}},
    data:{samplePackets:false,collectionPolicy:{...desiredPolicy(node.collectionPolicy),...portPolicy(node.collectionPolicy),reporting}}});
  if(!updated.count)return jsonError("采集设置已变更，请刷新",409);
  await writeAuditLog({actor:auth.username,action:"agent.reporting",targetType:"agent",targetId:id,detailJson:reporting});
  return NextResponse.json({ok:true});
}
