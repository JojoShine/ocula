import { NextResponse } from "next/server";
import type { Prisma } from "@prisma/client";
import prisma from "@/lib/prisma";
import { requireAdminSession } from "@/lib/api-auth";
import { buildPaginationMeta, parsePaginationParams } from "@/lib/pagination";
import { RISK_EVIDENCE_WHERE, buildFactListWhere } from "@/lib/fact-eligibility";

export async function GET(req: Request) {
  const auth = requireAdminSession(req);
  if (!auth.ok) return auth.response;

  const { searchParams } = new URL(req.url);
  const status = searchParams.get("status")?.trim() || undefined;
  const severity = searchParams.get("severity")?.trim() || undefined;
  const source = searchParams.get("source")?.trim() || undefined;
  const assetId = searchParams.get("assetId")?.trim() || undefined;
  const endpointId = searchParams.get("endpointId")?.trim() || undefined;
  const factId = searchParams.get("factId")?.trim() || undefined;
  const ruleCode = searchParams.get("ruleCode")?.trim() || undefined;
  const search = searchParams.get("search")?.trim() || undefined;
  const { page, pageSize, skip, take } = parsePaginationParams(searchParams, {
    defaultPageSize: 20,
    maxPageSize: 200,
  });

  const where = buildFactListWhere({
    status,
    severity,
    source,
    assetId,
    endpointId,
    factId,
    ruleCode,
    search,
  });

  const factInclude = {
    asset: {
      select: {
        id: true,
        host: true,
        serviceName: true,
        environment: true,
        exposure: true,
        status: true,
        owner: true,
      },
    },
    endpoint: {
      select: {
        id: true,
        method: true,
        normalizedPath: true,
        observedPort: true,
        authType: true,
        isShadow: true,
        hitCount: true,
      },
    },
    rule: {
      select: {
        id: true,
        code: true,
        name: true,
        category: true,
        severity: true,
        owaspApiTag: true,
        cveId: true,
        inTheWild: true,
      },
    },
    evidences: {
      where: RISK_EVIDENCE_WHERE,
      orderBy: [{ occurredAt: "desc" as const }],
      take: 1,
      select: {
        id: true,
        occurredAt: true,
        sourceIp: true,
        actorHash: true,
        httpStatus: true,
        authType: true,
        matchedDataTypes: true,
        matchedPaths: true,
        matchedCount: true,
        maskedResponseSnippet: true,
      },
    },
  } satisfies Prisma.RiskFactInclude;

  const [total, initialFacts] = await Promise.all([
    prisma.riskFact.count({ where }),
    prisma.riskFact.findMany({
      where,
      orderBy: [{ priorityScore: "desc" }, { lastSeenAt: "desc" }],
      skip,
      take,
      include: factInclude,
    }),
  ]);

  const pagination = buildPaginationMeta(total, page, pageSize);
  const facts =
    total > 0 && page > pagination.totalPages
      ? await prisma.riskFact.findMany({
          where,
          orderBy: [{ priorityScore: "desc" }, { lastSeenAt: "desc" }],
          skip: (pagination.page - 1) * pagination.pageSize,
          take: pagination.pageSize,
          include: factInclude,
        })
      : initialFacts;

  const items = facts.map(({ evidences, ...fact }) => ({
    ...fact,
    source: fact.source,
    latestEvidence: evidences[0] ?? null,
  }));

  return NextResponse.json({
    facts: items,
    total,
    page: pagination.page,
    pageSize: pagination.pageSize,
    totalPages: pagination.totalPages,
    pagination,
  });
}
