import { NextResponse } from "next/server";
import type { Prisma } from "@prisma/client";
import { z } from "zod";
import prisma from "@/lib/prisma";
import { AgentModeSchema } from "@/lib/protocol";
import { jsonError, parseJsonBody, requireAgentAuth } from "@/lib/api-auth";

const HeartbeatBodySchema = z.object({
  version: z.string().trim().min(1).max(64).optional(),
  mode: AgentModeSchema.optional(),
  statsJson: z.record(z.unknown()).optional(),
  stats: z.record(z.unknown()).optional(),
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

  const nextStats = parsed.data.statsJson ?? parsed.data.stats;

  await prisma.agentNode.update({
    where: { id: auth.agent.id },
    data: {
      lastHeartbeatAt: new Date(),
      ...(parsed.data.version !== undefined
        ? { version: parsed.data.version }
        : {}),
      ...(parsed.data.mode !== undefined ? { mode: parsed.data.mode } : {}),
      ...(nextStats !== undefined
        ? { statsJson: nextStats as Prisma.InputJsonValue }
        : {}),
    },
  });

  return NextResponse.json({ ok: true });
}
