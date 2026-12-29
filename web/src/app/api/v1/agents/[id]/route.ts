import {z} from "zod";
import { Prisma } from "@prisma/client";
import { reportingConfig } from "@/lib/agent-reporting";
import { collectionPolicy, portPolicy } from "@/lib/agent-policy";
import { NextResponse } from "next/server";
import prisma from "@/lib/prisma";
import { jsonError, parseJsonBody, requireAdminSession, writeAuditLog } from "@/lib/api-auth";

export async function DELETE(
  req: Request,
  context: { params: Promise<{ id: string }> }
) {
  const auth = requireAdminSession(req);
  if (!auth.ok) return auth.response;

  const { id } = await context.params;
  if (!id) return jsonError("Missing agent id", 400);

  const existing = await prisma.agentNode.findUnique({ where: { id } });
  if (!existing) {
    return jsonError("Agent not found", 404);
  }

  const revoked = await prisma.agentNode.update({
    where: { id },
    data: { status: "revoked", flowEpoch:null,flowDNS:false,flowProcess:false },
    select: {
      id: true,
      name: true,
      tokenPrefix: true,
      mode: true,
      version: true,
      status: true,
      lastHeartbeatAt: true,
      statsJson: true,
      createdAt: true,
    },
  });

  await writeAuditLog({
    actor: auth.username,
    action: "agent.revoke",
    targetType: "agent",
    targetId: id,
    detailJson: {
      name: revoked.name,
      tokenPrefix: revoked.tokenPrefix,
    },
  });

  return NextResponse.json({ ok: true, agent: revoked });
}

export async function PATCH(req: Request, context: { params: Promise<{ id: string }> }) {
  const auth = requireAdminSession(req);
  if (!auth.ok) return auth.response;
  if (req.headers.get("sec-fetch-site")==="cross-site" || !req.headers.get("content-type")?.startsWith("application/json")) {
    return jsonError("请从管理控制台操作。",403);
  }
  const body = await parseJsonBody(req);
  if (!body.ok) return body.response;
  const policy = collectionPolicy.safeParse(body.data);
  if (!policy.success || (policy.data.windowsInventory || policy.data.security || policy.data.nginxErrors || policy.data.dockerLogs) && !policy.data.host) return jsonError("采集设置无效",400);
  const { id } = await context.params;
  const current=await prisma.agentNode.findUnique({where:{id},select:{collectionPolicy:true,statsJson:true}});
  const capabilities=z.object({platform:z.literal("windows"),inventoryCapable:z.boolean().optional(),flowActive:z.boolean().optional()}).safeParse(current?.statsJson).data;
  if(policy.data.windowsInventory&&!capabilities?.inventoryCapable)return jsonError("请先升级 Windows 探针",409);
  if(capabilities&&policy.data.network&&capabilities.flowActive===undefined)return jsonError("请先在 Windows 主机授权网卡和端口",409);
  const reporting=reportingConfig(current?.collectionPolicy);
  const saved = await prisma.agentNode.updateMany({
    where: { id, mode:"unified", status:"active", collectionPolicy:{equals:current?.collectionPolicy??Prisma.DbNull} },
    data: { ...(!policy.data.network && {flowEpoch:null,flowDNS:false,flowProcess:false}), collectionPolicy:{...policy.data,...portPolicy(current?.collectionPolicy),...(reporting?{reporting}:{})} },
  });
  if (!saved.count) return jsonError("请选择有效的统一 Agent",409);
  await writeAuditLog({ actor:auth.username, action:"agent.collection_policy", targetType:"agent",
    targetId:id, detailJson:policy.data });
  return NextResponse.json({ ok:true, collectionPolicy:policy.data });
}
