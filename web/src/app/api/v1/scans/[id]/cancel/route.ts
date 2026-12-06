import { NextResponse } from "next/server";
import prisma from "@/lib/prisma";
import {
  jsonError,
  requireAdminSession,
  writeAuditLog,
} from "@/lib/api-auth";
import { cancelScanJob } from "@/lib/active-scanner";

export async function POST(
  req: Request,
  context: { params: Promise<{ id: string }> }
) {
  const auth = requireAdminSession(req);
  if (!auth.ok) return auth.response;

  const { id } = await context.params;
  if (!id) return jsonError("Missing scan job id", 400);

  const existing = await prisma.scanJob.findUnique({ where: { id } });
  if (!existing) {
    return jsonError("Scan job not found", 404);
  }

  const signalled = cancelScanJob(id);

  if (existing.status === "queued" || existing.status === "running") {
    await prisma.scanJob.updateMany({
      where: {
        id,
        status: { in: ["queued", "running"] },
      },
      data: {
        status: "cancelled",
        finishedAt: new Date(),
      },
    });
  }

  const updated = await prisma.scanJob.findUnique({ where: { id } });

  await writeAuditLog({
    actor: auth.username,
    action: "scan.cancel",
    targetType: "scan_job",
    targetId: id,
    detailJson: {
      previousStatus: existing.status,
      signalled,
      status: updated?.status ?? existing.status,
    },
  });

  return NextResponse.json({
    ok: true,
    signalled,
    job: updated ?? existing,
  });
}
