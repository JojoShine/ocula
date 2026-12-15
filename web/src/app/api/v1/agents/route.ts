import { NextResponse } from "next/server";
import { z } from "zod";
import prisma from "@/lib/prisma";
import { generateAgentToken } from "@/lib/auth";
import { freshHost } from "@/lib/host-metrics";
import { AgentModeSchema } from "@/lib/protocol";
import {
  jsonError,
  parseJsonBody,
  requireAdminSession,
  writeAuditLog,
} from "@/lib/api-auth";

const CreateAgentSchema = z.object({
  name: z.string().trim().min(1, "name is required").max(120),
  mode: AgentModeSchema.default("sniff"),
});

const ONLINE_WINDOW_MS = 2 * 60 * 1000;

export async function GET(req: Request) {
  const auth = requireAdminSession(req);
  if (!auth.ok) return auth.response;

  const agents = await prisma.agentNode.findMany({
    orderBy: [{ createdAt: "desc" }],
    select: {
      id: true,
      name: true,
      tokenPrefix: true,
      mode: true,
      version: true,
      status: true,
      lastHeartbeatAt: true,
      statsJson: true,
      logCollection: true,
      createdAt: true,
    },
  });

  const nowMs = Date.now();
  const items = agents.map((agent) => ({
    ...agent,
    hostFresh: freshHost((agent.statsJson as Record<string, unknown> | null)?.hostReceivedAt, nowMs),
    online:
      agent.status === "active" &&
      agent.lastHeartbeatAt !== null &&
      nowMs - agent.lastHeartbeatAt.getTime() <= ONLINE_WINDOW_MS,
  }));

  return NextResponse.json({ agents: items, total: items.length });
}

export async function POST(req: Request) {
  const auth = requireAdminSession(req);
  if (!auth.ok) return auth.response;

  const body = await parseJsonBody(req);
  if (!body.ok) return body.response;

  const parsed = CreateAgentSchema.safeParse(body.data);
  if (!parsed.success) {
    return jsonError("Invalid agent payload", 400, parsed.error.flatten());
  }

  const { token, tokenHash, tokenPrefix } = generateAgentToken();

  const agent = await prisma.agentNode.create({
    data: {
      name: parsed.data.name,
      mode: parsed.data.mode,
      tokenHash,
      tokenPrefix,
      status: "active",
    },
    select: {
      id: true,
      name: true,
      tokenPrefix: true,
      mode: true,
      version: true,
      status: true,
      lastHeartbeatAt: true,
      statsJson: true,
      logCollection: true,
      createdAt: true,
    },
  });

  await writeAuditLog({
    actor: auth.username,
    action: "agent.create",
    targetType: "agent",
    targetId: agent.id,
    detailJson: {
      name: agent.name,
      mode: agent.mode,
      tokenPrefix: agent.tokenPrefix,
    },
  });

  return NextResponse.json(
    {
      ok: true,
      agent: { ...agent, online: false },
      token,
    },
    { status: 201 }
  );
}
