import { randomUUID } from "node:crypto";
import { NextResponse } from "next/server";
import { Prisma } from "@prisma/client";
import { jsonError, parseJsonBody, requireAdminSession, writeAuditLog } from "@/lib/api-auth";
import { logCollection, logCollectionCommand, logSourceQuery, logSourceRequest, logSourceResult, supportsLogSources } from "@/lib/agent-log-sources";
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
    select: { status: true, lastHeartbeatAt: true, statsJson: true },
  });
  if (!agent || agent.status !== "active") return jsonError("采集 Agent 不可用", 404);
  if (!supportsLogSources(agent.statsJson)) return jsonError("此 Agent 版本尚不支持日志源检查", 409);

  const now = Date.now();
  if (!agent.lastHeartbeatAt || now - agent.lastHeartbeatAt.getTime() > PROBE_WINDOW_MS) {
    return jsonError("采集 Agent 当前离线", 409);
  }

  const source = input.action === "verify"
    ? { startAtEnd: true, ...input.source, path: input.path }
    : null;
  if (source?.host && (!parseAssetAuthority(source.host) || source.host.toLowerCase() === "unknown.invalid")) {
    return jsonError("请输入有效的专用域名或 IP，可带端口", 400);
  }

  const probe = {
    requestId: randomUUID(),
    action: input.action,
    path: input.action === "verify" ? input.path : null,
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
  const auth = requireAdminSession(req);
  if (!auth.ok) return auth.response;
  const params = new URL(req.url).searchParams;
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
  if (!agent || agent.status !== "active" || agent.mode !== "logs") {
    return jsonError("请选择日志采集模式的 Agent", 409);
  }

  let source: Prisma.InputJsonValue | typeof Prisma.DbNull = Prisma.DbNull;
  if (action === "start") {
    const probe = await prisma.agentLogSourceProbe.findUnique({ where: { agentId } });
    const verified = logSourceResult.safeParse(probe?.result);
    const settings = logCollection.safeParse(probe?.source);
    if (probe?.requestId !== parsed.data.requestId || !settings.success || !verified.success ||
      verified.data.action !== "verify" || verified.data.verification.status !== "verified") {
      return jsonError("请先验证日志源", 409);
    }
    source = settings.data;
  }

  await prisma.agentNode.update({ where: { id: agentId }, data: { logCollection: source } });
  await writeAuditLog({
    actor: auth.username, action: `agent.log_collection.${action}`,
    targetType: "agent", targetId: agentId,
  });
  return NextResponse.json({ ok: true });
}
