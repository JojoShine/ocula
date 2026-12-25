import { NextResponse } from "next/server";
import prisma from "@/lib/prisma";
import { jsonError, requireReadSession } from "@/lib/api-auth";

export async function GET(
  req: Request,
  context: { params: Promise<{ id: string }> }
) {
  const auth = await requireReadSession(req);
  if (!auth.ok) return auth.response;

  const { id } = await context.params;
  if (!id) return jsonError("Missing scan job id", 400);

  const job = await prisma.scanJob.findUnique({
    where: { id },
  });

  if (!job) {
    return jsonError("Scan job not found", 404);
  }

  const assets =
    job.assetIds.length > 0
      ? await prisma.asset.findMany({
          where: { id: { in: job.assetIds } },
          select: {
            id: true,
            host: true,
            serviceName: true,
            environment: true,
            exposure: true,
            scanAuthorized: true,
            scanTargetUrl: true,
            lastScannedAt: true,
          },
        })
      : [];

  return NextResponse.json({ job, assets });
}
