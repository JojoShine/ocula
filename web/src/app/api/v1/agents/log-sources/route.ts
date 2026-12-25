import { acceptsLogs, desiredPolicy } from "@/lib/agent-policy";
import { posix } from "node:path";
import { randomUUID } from "node:crypto";
import { NextResponse } from "next/server";
import { Prisma } from "@prisma/client";
import { jsonError, parseJsonBody, requireAdminSession, requireReadSession, writeAuditLog } from "@/lib/api-auth";
import { discovery, recommend } from "@/lib/log-discovery";
import { collections, supportsSmartLogs, logCollection, logCollectionCommand, logSourceQuery, logSourceRequest, logSourceResult, supportsLogSources } from "@/lib/agent-log-sources";
import prisma from "@/lib/prisma";
import { parseAssetAuthority } from "@/lib/asset-host";

const PROBE_WINDOW_MS = 2 * 60 * 1000;

export async function POST(req: Request) {
  const auth = requireAdminSession(req);
  if (!auth.ok) return auth.response;
  const body = await parseJsonBody(req);
  if (!body.ok) return body.response;

  const parsed = logSourceRequest.safeParse(body.data);
  if (!parsed.success) {
    return jsonError("请选择 Agent 并填写有效的日志路径", 400, parsed.error.flatten());
  }

  const input = parsed.data;
  const agent = await prisma.agentNode.findUnique({
    where: { id: input.agentId },
    select: { mode:true, collectionPolicy:true, status: true, lastHeartbeatAt: true, statsJson: true },
  });
  if (!agent || agent.status !== "active") return jsonError("采集 Agent 不可用", 404);
  if (input.action==="discover" && agent.mode==="unified" && !desiredPolicy(agent.collectionPolicy).discovery)
    return jsonError("请在节点采集设置中开启自动发现",409);
  if (!supportsLogSources(agent.statsJson)) return jsonError("此 Agent 版本尚不支持日志源检查", 409);

  const now = Date.now();
  if (!agent.lastHeartbeatAt || now - agent.lastHeartbeatAt.getTime() > PROBE_WINDOW_MS) {
    return jsonError("采集 Agent 当前离线", 409);
  }

  const source = input.action === "verify"
    ? { startAtEnd: true, ...input.source, path: posix.normalize(input.path) }
    : null;
  if (source?.host && (!parseAssetAuthority(source.host) || source.host.toLowerCase() === "unknown.invalid")) {
    return jsonError("请输入有效的专用域名或 IP，可带端口", 400);
  }

  const probe = {
    requestId: randomUUID(),
    action: input.action,
    path: source?.path??null,
    expiresAt: new Date(now + PROBE_WINDOW_MS),
    source: source ? source : Prisma.DbNull,
  };
  await prisma.agentLogSourceProbe.upsert({
    where: { agentId: input.agentId },
    create: { agentId: input.agentId, ...probe },
    update: { ...probe, result: Prisma.DbNull },
  });
  await writeAuditLog({
    actor: auth.username,
    action: `agent.log_sources.${input.action}`,
    targetType: "agent",
    targetId: input.agentId,
    detailJson: { requestId: probe.requestId },
  });

  return NextResponse.json({ requestId: probe.requestId, expiresAt: probe.expiresAt }, { status: 202 });
}

export async function GET(req: Request) {
  const auth = await requireReadSession(req);
  if (!auth.ok) return auth.response;
  const params = new URL(req.url).searchParams;
  if (!params.has("requestId")) {
    const id=logSourceQuery.shape.agentId.safeParse(params.get("agentId"));
    if (!id.success) return jsonError("请选择 Agent",400);
    const agent=await prisma.agentNode.findUnique({where:{id:id.data},select:{logDiscovery:true}});
    if (!agent) return jsonError("未找到 Agent",404);
    const view=discovery.safeParse(agent.logDiscovery).data;
    if (!view) return NextResponse.json(null,{headers:{"Cache-Control":"no-store"}});
    const systems=view.candidates.length?await prisma.businessSystem.findMany({
      select:{id:true,name:true,rules:true,accessUrl:true,agents:{where:{id:id.data},select:{id:true}}},
    }):[];
    return NextResponse.json({...view,candidates:recommend(view,systems)},{headers:{"Cache-Control":"no-store"}});
  }
  const query = logSourceQuery.safeParse({ agentId: params.get("agentId"), requestId: params.get("requestId") });
  if (!query.success) return jsonError("日志源检查参数不正确", 400);

  const probe = await prisma.agentLogSourceProbe.findUnique({ where: { agentId: query.data.agentId } });
  if (!probe || probe.requestId !== query.data.requestId) return jsonError("检查请求已被替换或不存在", 404);

  const result = logSourceResult.safeParse(probe.result);
  const status = probe.expiresAt.getTime() <= Date.now() ? "expired" : "pending";
  return NextResponse.json(
    result.success ? { status: "completed", result: result.data } : { status },
    { headers: { "Cache-Control": "no-store" } },
  );
}

export async function PATCH(req: Request) {
  const auth = requireAdminSession(req);
  if (!auth.ok) return auth.response;
  const body = await parseJsonBody(req);
  if (!body.ok) return body.response;

  const parsed = logCollectionCommand.safeParse(body.data);
  if (!parsed.success) return jsonError("日志采集配置无效", 400);
  const { agentId, action } = parsed.data;

  const agent = await prisma.agentNode.findUnique({ where: { id: agentId } });
  if (!agent || agent.status!=="active") return jsonError("采集 Agent 不可用",409);
  if (action==="ack") {
    const current=discovery.safeParse(agent.logDiscovery).data;
    if (!current || current.at!==parsed.data.at) return jsonError("发现结果已更新，请刷新",409);
    const changed=await prisma.agentNode.updateMany({
      where:{id:agentId,logDiscovery:{equals:agent.logDiscovery??Prisma.DbNull}},
      data:{logDiscovery:{at:current.at,candidates:current.candidates,services:current.services,changes:[]}},
    });
    if (!changed.count) return jsonError("发现结果已更新，请刷新",409);
  } else {
    if (!acceptsLogs(agent.mode)) return jsonError("请选择日志采集模式的 Agent",409);
    const current=collections(agent.logCollection);
    const multi=action==="add" || action==="remove";
    if (multi && !supportsSmartLogs(agent.statsJson)) return jsonError("请升级 Agent 后再管理多个日志源",409);
    if (!multi && current.length>1) return jsonError("请指定需要操作的日志源",409);
    let next:typeof current=[];
    if (action==="start" || action==="add") {
      if (agent.mode==="unified" && !desiredPolicy(agent.collectionPolicy).logs)
        return jsonError("请在节点采集设置中开启日志采集",409);
      const probe=await prisma.agentLogSourceProbe.findUnique({where:{agentId}});
      const verified=logSourceResult.safeParse(probe?.result);
      const settings=logCollection.safeParse(probe?.source);
      if (probe?.requestId!==parsed.data.requestId || probe.expiresAt.getTime()<=Date.now() || !settings.success ||
          !verified.success || verified.data.id!==probe.requestId || verified.data.action!=="verify" ||
          verified.data.verification.status!=="verified" || !verified.data.verification.matchedLines ||
          verified.data.verification.matchedLines!==verified.data.verification.sampledLines) {
        return jsonError("请重新验证日志源",409);
      }
      next=action==="add"?current.slice():[];
      const index=next.findIndex(item=>item.path===settings.data.path);
      if (index<0) next.push(settings.data);
      else next[index]=settings.data;
      if (next.length>8) return jsonError("每个 Agent 最多同时采集 8 个日志源",409);
    } else if (action==="remove") {
      const path=parsed.data.path;
      next=current.filter(item=>item.path!==path);
      if (next.length===current.length) return jsonError("该日志源已停止",409);
    }
    const data={logCollection:next.length>1?next:next[0]??Prisma.DbNull};
    if (multi) {
      const updated=await prisma.agentNode.updateMany({
        where:{id:agentId,status:"active",mode:agent.mode,logCollection:{equals:agent.logCollection??Prisma.DbNull}},data,
      });
      if (!updated.count) return jsonError("日志源已更新，请刷新后重试",409);
    } else await prisma.agentNode.update({where:{id:agentId},data});
  }
  await writeAuditLog({
    actor: auth.username, action: `agent.log_collection.${action}`,
    targetType: "agent", targetId: agentId,
  });
  return NextResponse.json({ ok: true });
}
