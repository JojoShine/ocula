import { NextResponse } from "next/server";
import { z } from "zod";
import prisma from "@/lib/prisma";
import {
  jsonError,
  requireAdminSession,
  writeAuditLog,
} from "@/lib/api-auth";
import { ALL_SCAN_PROFILES, detectNucleiBinary } from "@/lib/active-probes";
import { launchScanJobInBackground } from "@/lib/active-scanner";
import { ensureScanSchedulerStarted } from "@/lib/scan-scheduler";
import { buildPaginationMeta, parsePaginationParams } from "@/lib/pagination";

const ScanProfileEnum = z.enum([
  "exposures",
  "headers_cors",
  "tls",
  "api_reverify",
  "nuclei_cve",
]);

const CreateScanJobSchema = z.object({
  assetIds: z.array(z.string().trim().min(1)).max(200).optional(),
  profiles: z.array(ScanProfileEnum).min(1).max(10).optional(),
});

export async function GET(req: Request) {
  const auth = requireAdminSession(req);
  if (!auth.ok) return auth.response;

  ensureScanSchedulerStarted();

  const { searchParams } = new URL(req.url);
  const { page, pageSize, skip, take } = parsePaginationParams(searchParams, {
    defaultPageSize: 10,
    maxPageSize: 100,
  });

  const [total, initialJobs, nuclei, authorizedAssets] = await Promise.all([
    prisma.scanJob.count(),
    prisma.scanJob.findMany({
      orderBy: [{ createdAt: "desc" }],
      skip,
      take,
    }),
    detectNucleiBinary(),
    prisma.asset.findMany({
      where: { scanAuthorized: true },
      orderBy: [{ lastScannedAt: "desc" }, { lastSeenAt: "desc" }],
      select: {
        id: true,
        host: true,
        serviceName: true,
        scanTargetUrl: true,
        lastScannedAt: true,
      },
    }),
  ]);

  const pagination = buildPaginationMeta(total, page, pageSize);
  const jobs =
    total > 0 && page > pagination.totalPages
      ? await prisma.scanJob.findMany({
          orderBy: [{ createdAt: "desc" }],
          skip: (pagination.page - 1) * pagination.pageSize,
          take: pagination.pageSize,
        })
      : initialJobs;

  return NextResponse.json({
    jobs,
    total,
    page: pagination.page,
    pageSize: pagination.pageSize,
    totalPages: pagination.totalPages,
    pagination,
    nucleiAvailable: nuclei.available,
    nucleiPath: nuclei.path,
    scannerRuntime: { platform: process.platform, arch: process.arch },
    authorizedAssetsCount: authorizedAssets.length,
    authorizedAssets,
  });
}

export async function POST(req: Request) {
  const auth = requireAdminSession(req);
  if (!auth.ok) return auth.response;

  ensureScanSchedulerStarted();

  let rawBody: unknown = {};
  const rawText = await req.text();
  if (rawText.trim()) {
    try {
      rawBody = JSON.parse(rawText);
    } catch {
      return jsonError("Invalid JSON request body", 400);
    }
  }

  const parsed = CreateScanJobSchema.safeParse(rawBody);
  if (!parsed.success) {
    return jsonError("扫描参数校验失败", 400, parsed.error.flatten());
  }

  const requestedIds = parsed.data.assetIds;
  const authorizedAssets = await prisma.asset.findMany({
    where: {
      scanAuthorized: true,
      ...(requestedIds && requestedIds.length > 0
        ? { id: { in: requestedIds } }
        : {}),
    },
    select: {
      id: true,
      host: true,
    },
  });

  if (authorizedAssets.length === 0) {
    return jsonError(
      requestedIds && requestedIds.length > 0
        ? "所选资产均未开启主动扫描授权（scanAuthorized=true），出于合规安全限制，拒绝扫描未授权资产。"
        : "当前暂无已开启主动扫描授权（scanAuthorized=true）的资产，请先在资产管理中授权目标资产后再发起扫描。",
      400
    );
  }

  const profiles =
    parsed.data.profiles && parsed.data.profiles.length > 0
      ? Array.from(new Set(parsed.data.profiles))
      : [...ALL_SCAN_PROFILES];

  const job = await prisma.scanJob.create({
    data: {
      trigger: "manual",
      actor: auth.username,
      assetIds: authorizedAssets.map((a) => a.id),
      profiles,
      status: "queued",
      totalTargets: authorizedAssets.length,
    },
  });

  await writeAuditLog({
    actor: auth.username,
    action: "scan.create",
    targetType: "scan_job",
    targetId: job.id,
    detailJson: {
      trigger: "manual",
      assetIds: job.assetIds,
      profiles: job.profiles,
      totalTargets: job.totalTargets,
    },
  });

  launchScanJobInBackground(job.id);

  return NextResponse.json({ ok: true, job }, { status: 202 });
}
