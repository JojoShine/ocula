import { NextResponse } from "next/server";
import { Prisma } from "@prisma/client";
import { z } from "zod";
import prisma from "@/lib/prisma";
import { logCollection, logSourceResult, supportsLogSources } from "@/lib/agent-log-sources";
import { recordHost } from "@/lib/host-history";
import { stampHost } from "@/lib/host-metrics";
import { AgentModeSchema } from "@/lib/protocol";
import { jsonError, parseJsonBody, requireAgentAuth } from "@/lib/api-auth";

const HeartbeatBodySchema = z.object({
  version: z.string().trim().min(1).max(64).optional(),
  mode: AgentModeSchema.optional(),
  statsJson: z.record(z.unknown()).optional(),
  stats: z.record(z.unknown()).optional(),
  logSourceResult: logSourceResult.optional(),
});

export async function POST(req: Request) {
  const auth = await requireAgentAuth(req);
  if (!auth.ok) return auth.response;

  const contentLength = req.headers.get("content-length");
  let rawData: unknown = {};
  if (contentLength !== "0") {
    const text = await req.text();
    if (text.trim().length > 0) {
      try {
        rawData = JSON.parse(text);
      } catch {
        return jsonError("Invalid JSON heartbeat payload", 400);
      }
    }
  } else {
    const parsedBody = await parseJsonBody(req).catch(() => ({
      ok: true as const,
      data: {},
    }));
    rawData = parsedBody.ok ? parsedBody.data : {};
  }

  const parsed = HeartbeatBodySchema.safeParse(rawData);
  if (!parsed.success) {
    return jsonError("Invalid heartbeat payload", 400, parsed.error.flatten());
  }

  if (parsed.data.mode && (parsed.data.mode === "logs") !== (auth.agent.mode === "logs")) {
    return jsonError("Agent token does not match logs mode", 403);
  }
  const at = new Date();
  const nextStats = stampHost(parsed.data.statsJson ?? parsed.data.stats, +at);

  const update = {
    where: { id: auth.agent.id },
    data: {
      lastHeartbeatAt: at,
      ...(parsed.data.version !== undefined ? { version: parsed.data.version } : {}),
      ...(parsed.data.mode !== undefined ? { mode: parsed.data.mode } : {}),
      ...(nextStats !== undefined ? { statsJson: nextStats as Prisma.InputJsonValue } : {}),
    },
  };
  if (nextStats?.host) {
    await prisma.$transaction(async tx => {
      await tx.agentNode.update(update);
      await recordHost(tx, {agentId:auth.agent.id}, at, nextStats.host);
    });
  } else {
    await prisma.agentNode.update(update);
  }

  const result = parsed.data.logSourceResult;
  const config = logCollection.safeParse(auth.agent.logCollection);
  const desired = auth.agent.mode === "logs"
    ? { logCollection: config.success ? config.data : null }
    : {};
  if (result) {
    await prisma.agentLogSourceProbe.updateMany({
      where: {
        agentId: auth.agent.id,
        requestId: result.id,
        action: result.action,
        expiresAt: { gt: new Date() },
        result: { equals: Prisma.DbNull },
      },
      data: { result },
    });
  } else if (supportsLogSources(nextStats)) {
    const probe = await prisma.agentLogSourceProbe.findUnique({ where: { agentId: auth.agent.id } });
    if (probe && probe.result === null && probe.expiresAt.getTime() > Date.now()) {
      const source = logCollection.safeParse(probe.source);
      return NextResponse.json({
        ok: true,
        ...desired,
        logSourceProbe: {
          id: probe.requestId, action: probe.action,
          ...(probe.path ? { path: probe.path } : {}),
          ...(source.success ? { source: source.data } : {}),
        },
      });
    }
  }

  return NextResponse.json(result ? { ok: true } : { ok: true, ...desired });
}
