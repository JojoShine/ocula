import { randomUUID } from "node:crypto";
import { Prisma } from "@prisma/client";
import { NextResponse } from "next/server";
import { z } from "zod";
import { versionState } from "@/lib/agent-management";
import { desiredPolicy } from "@/lib/agent-policy";
import { jsonError, parseJsonBody, requireAdminSession, writeAuditLog } from "@/lib/api-auth";
import prisma from "@/lib/prisma";

export async function PATCH(req:Request,context:{params:Promise<{id:string}>}) {
  const auth=requireAdminSession(req);
  if (!auth.ok) return auth.response;
  if (req.headers.get("sec-fetch-site")==="cross-site" || !req.headers.get("content-type")?.startsWith("application/json"))
    return jsonError("请从管理控制台操作",403);
  const body=await parseJsonBody(req);
  if (!body.ok) return body.response;
  const data=z.object({enabled:z.boolean(),dns:z.boolean().optional(),process:z.boolean().optional()}).strict().safeParse(body.data).data;
  if (!data) return jsonError("请明确选择是否授权网络会话采集",400);
  const {id}=await context.params;
  const node=await prisma.agentNode.findUnique({where:{id},select:{collectionPolicy:true,statsJson:true,flowEpoch:true,flowDNS:true,flowProcess:true,version:true,lastHeartbeatAt:true}});
  if (!node) return jsonError("节点不存在",404);
  if (data.enabled && (!desiredPolicy(node.collectionPolicy).network || !node.lastHeartbeatAt ||
    +node.lastHeartbeatAt<Date.now()-120000 || !z.object({flowActive:z.boolean()}).safeParse(node.statsJson).success))
    return jsonError("请先启用旁路，并确认支持网络会话的节点已通过 HTTPS 上报心跳",409);
  const flowDNS=data.enabled && (data.dns??node.flowDNS);
  const flowProcess=data.enabled && (data.process??node.flowProcess);
  const win=z.object({platform:z.literal("windows"),flowActive:z.boolean()}).safeParse(node.statsJson).success;
  if ((flowDNS||flowProcess) && !win && !(["已是当前版本","高于安装包"].includes(versionState(node.version,"0.5.1")))) return jsonError("请升级到 0.5.1 或以上版本",409);
  const changed=flowDNS!==node.flowDNS || flowProcess!==node.flowProcess;
  const result=await prisma.agentNode.updateMany({
    where:{id,status:"active",mode:"unified",flowEpoch:node.flowEpoch,
      collectionPolicy:{equals:node.collectionPolicy??Prisma.DbNull}},
    data:{flowDNS,flowProcess,flowEpoch:data.enabled ? (changed?randomUUID():node.flowEpoch??randomUUID()) : null},
  });
  if (!result.count) return jsonError("节点状态已变化，请刷新",409);
  await writeAuditLog({actor:auth.username,action:"agent.sessions",targetType:"agent",targetId:id,detailJson:{...data,flowDNS,flowProcess}});
  return NextResponse.json({ok:true,...data});
}
