import { NextResponse } from "next/server";
import { z } from "zod";
import prisma from "@/lib/prisma";
import {
  jsonError,
  parseJsonBody,
  requireAdminSession,
  writeAuditLog,
} from "@/lib/api-auth";
import {
  computeExpiresAtFromTtlDays,
  evaluateWhitelistHealth,
} from "@/lib/governance";

const PatchWhitelistSchema = z.object({
  renewDays: z.number().positive().max(3650).nullable().optional(),
  status: z.enum(["active", "disabled"]).optional(),
  reason: z.string().trim().min(1).max(500).optional(),
});

export async function PATCH(
  req: Request,
  context: { params: Promise<{ id: string }> }
) {
  const auth = requireAdminSession(req);
  if (!auth.ok) return auth.response;

  const { id } = await context.params;
  if (!id) return jsonError("Missing whitelist id", 400);

  const body = await parseJsonBody(req);
  if (!body.ok) return body.response;

  const parsed = PatchWhitelistSchema.safeParse(body.data);
  if (!parsed.success) {
    return jsonError(
      "Invalid whitelist update payload",
      400,
      parsed.error.flatten()
    );
  }

  const existing = await prisma.ingestWhitelist.findUnique({ where: { id } });
  if (!existing) {
    return jsonError("Whitelist entry not found", 404);
  }

  const data = parsed.data;
  const nowMs = Date.now();
  const updateData: {
    expiresAt?: Date | null;
    status?: string;
    driftReason?: string | null;
    reason?: string;
  } = {};

  if (data.renewDays !== undefined) {
    updateData.expiresAt = computeExpiresAtFromTtlDays(data.renewDays, nowMs);
    updateData.status = "active";
    updateData.driftReason = null;
  } else if (data.status !== undefined) {
    updateData.status = data.status;
    if (data.status === "active" && existing.status === "drifted") {
      updateData.driftReason = null;
    }
  }

  if (data.reason !== undefined) {
    updateData.reason = data.reason;
  }

  const updated = await prisma.ingestWhitelist.update({
    where: { id },
    data: updateData,
    include: {
      asset: {
        select: {
          id: true,
          host: true,
          serviceName: true,
        },
      },
      endpoint: {
        select: {
          id: true,
          method: true,
          normalizedPath: true,
          assetId: true,
        },
      },
    },
  });

  await writeAuditLog({
    actor: auth.username,
    action: data.renewDays !== undefined ? "whitelist.renew" : "whitelist.update",
    targetType: "ingest_whitelist",
    targetId: id,
    detailJson: {
      previousStatus: existing.status,
      nextStatus: updated.status,
      renewDays: data.renewDays ?? null,
      expiresAt: updated.expiresAt?.toISOString() ?? null,
      reason: updated.reason,
    },
  });

  const health = evaluateWhitelistHealth(updated, nowMs);
  return NextResponse.json({
    ok: true,
    whitelist: {
      ...updated,
      effectiveStatus: health.effectiveStatus,
      isExpired: health.isExpired,
      isExpiringSoon: health.isExpiringSoon,
      isZombie: health.isZombie,
      remainingDays: health.remainingDays,
    },
  });
}

export async function DELETE(
  req: Request,
  context: { params: Promise<{ id: string }> }
) {
  const auth = requireAdminSession(req);
  if (!auth.ok) return auth.response;

  const { id } = await context.params;
  if (!id) return jsonError("Missing whitelist id", 400);

  const existing = await prisma.ingestWhitelist.findUnique({ where: { id } });
  if (!existing) {
    return jsonError("Whitelist entry not found", 404);
  }

  await prisma.ingestWhitelist.delete({ where: { id } });

  await writeAuditLog({
    actor: auth.username,
    action: "whitelist.delete",
    targetType: "ingest_whitelist",
    targetId: id,
    detailJson: {
      scope: existing.scope,
      reason: existing.reason,
    },
  });

  return NextResponse.json({ ok: true });
}
