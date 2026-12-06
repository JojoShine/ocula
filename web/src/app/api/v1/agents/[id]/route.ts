import { NextResponse } from "next/server";
import prisma from "@/lib/prisma";
import { jsonError, requireAdminSession, writeAuditLog } from "@/lib/api-auth";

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
    data: { status: "revoked" },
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
