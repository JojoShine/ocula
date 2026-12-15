import { isIP } from "node:net";
import { NextResponse } from "next/server";
import type { Prisma } from "@prisma/client";
import prisma from "@/lib/prisma";
import { requireAdminSession } from "@/lib/api-auth";
import { buildPaginationMeta, parsePaginationParams } from "@/lib/pagination";
import { ACTIONABLE_FACT_WHERE } from "@/lib/fact-eligibility";

export async function GET(req: Request) {
  const auth = requireAdminSession(req);
  if (!auth.ok) return auth.response;

  const { searchParams } = new URL(req.url);
  const search = searchParams.get("search")?.trim() || undefined;
  const status = searchParams.get("status")?.trim() || undefined;
  const exposure = searchParams.get("exposure")?.trim() || undefined;
  const { page, pageSize, skip, take } = parsePaginationParams(searchParams, {
    defaultPageSize: 20,
    maxPageSize: 200,
  });

  const where: Prisma.AssetWhereInput = {
    inventoryExcluded: false,
    ...(status ? { status } : {}),
    ...(exposure ? { exposure } : {}),
    ...(search
      ? {
          OR: [
            { host: { contains: search, mode: "insensitive" } },
            { serviceName: { contains: search, mode: "insensitive" } },
            { owner: { contains: search, mode: "insensitive" } },
            {
              endpoints: {
                some: {
                  normalizedPath: { contains: search, mode: "insensitive" },
                },
              },
            },
          ],
        }
      : {}),
  };

  const assetInclude = {
    endpoints: {
      orderBy: [{ lastSeenAt: "desc" as const }],
      include: {
        sensitiveFields: {
          orderBy: [{ level: "desc" as const }, { hitCount: "desc" as const }],
          select: {
            id: true,
            direction: true,
            jsonPath: true,
            dataType: true,
            level: true,
            maxBatchCount: true,
            hitCount: true,
            lastSeenAt: true,
          },
        },
        _count: {
          select: {
            riskFacts: {
              where: ACTIONABLE_FACT_WHERE,
            },
          },
        },
      },
    },
    _count: {
      select: {
        riskFacts: {
          where: ACTIONABLE_FACT_WHERE,
        },
      },
    },
  } satisfies Prisma.AssetInclude;

  const [total, initialAssets] = await Promise.all([
    prisma.asset.count({ where }),
    prisma.asset.findMany({
      where,
      orderBy: [{ lastSeenAt: "desc" }],
      skip,
      take,
      include: assetInclude,
    }),
  ]);

  const pagination = buildPaginationMeta(total, page, pageSize);
  const assets =
    total > 0 && page > pagination.totalPages
      ? await prisma.asset.findMany({
          where,
          orderBy: [{ lastSeenAt: "desc" }],
          skip: (pagination.page - 1) * pagination.pageSize,
          take: pagination.pageSize,
          include: assetInclude,
        })
      : initialAssets;

  const items = assets.map((asset) => {
    const rows = asset.endpoints.map((ep) => ({
      resourceKind: ep.resourceKind,
      id: ep.id,
      assetId: ep.assetId,
      method: ep.method,
      normalizedPath: ep.normalizedPath,
      observedPort: ep.observedPort || null,
      authType: ep.authType,
      isShadow: ep.isShadow,
      hitCount: ep.hitCount,
      avgResponseBytes: ep.avgResponseBytes,
      statusCodesJson: ep.statusCodesJson,
      requestKeysJson: ep.requestKeysJson,
      responseKeysJson: ep.responseKeysJson,
      firstSeenAt: ep.firstSeenAt,
      lastSeenAt: ep.lastSeenAt,
      sensitiveFields: ep.sensitiveFields,
      activeRiskFactsCount: ep._count.riskFacts,
    }));

    const endpoints = rows.filter(ep => ep.resourceKind === "api");
    const shadowEndpointsCount = endpoints.filter((ep) => ep.isShadow).length;

    return {
      id: asset.id,
      host: asset.host,
      hostType: isIP(asset.host.replace(/^\[|\]$/g, "")) ? "ip" : "domain",
      serviceName: asset.serviceName,
      environment: asset.environment,
      exposure: asset.exposure,
      status: asset.status,
      owner: asset.owner,
      tags: asset.tags,
      scanAuthorized: asset.scanAuthorized,
      scanTargetUrl: asset.scanTargetUrl,
      lastScannedAt: asset.lastScannedAt,
      firstSeenAt: asset.firstSeenAt,
      lastSeenAt: asset.lastSeenAt,
      endpointsCount: endpoints.length,
      shadowEndpointsCount,
      activeRiskFactsCount: asset._count.riskFacts,
      endpoints,
      otherResources: rows.filter(ep => ep.resourceKind !== "api"),
    };
  });

  return NextResponse.json({
    assets: items,
    total,
    page: pagination.page,
    pageSize: pagination.pageSize,
    totalPages: pagination.totalPages,
    pagination,
  });
}
