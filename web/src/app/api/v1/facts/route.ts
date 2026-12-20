import { evidenceSummaries } from "@/lib/evidence-summary";
import { factPortGroups } from "@/lib/fact-groups";
import { factReview } from "@/lib/risk-review";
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
    kind: searchParams.get("kind") ?? undefined,
    status,
    severity,
    source,
    assetId,
    endpointId,
    factId,
    ruleCode,
    search,
  });

  const groupPorts = searchParams.get("groupBy")==="interface" && !factId && !endpointId &&
    (!source || source==="passive_traffic");
  const groups = groupPorts ? await factPortGroups(prisma,!!search) : undefined;
  if (groups?.size) {
    where.id = {notIn:[...groups].flatMap(([leader,members])=>members.filter(m=>m.id!==leader).map(m=>m.id))};
  }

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
      },
    },
  } satisfies Prisma.RiskFactInclude;

  const [total, initialFacts] = await Promise.all([
    prisma.riskFact.count({ where }),
    prisma.riskFact.findMany({
      where,
      orderBy: [{ priorityScore: "desc" }, { lastSeenAt: "desc" }, {id:"asc"}],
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
          orderBy: [{ priorityScore: "desc" }, { lastSeenAt: "desc" }, {id:"asc"}],
          skip: (pagination.page - 1) * pagination.pageSize,
          take: pagination.pageSize,
          include: factInclude,
        })
      : initialFacts;

  const summaries = await evidenceSummaries(facts.flatMap(f => f.evidences.map(e => e.id)));
  const items = facts.map(({ evidences, ...fact }) => {
    const latest = evidences[0];
    const review = factReview(fact, latest && { ...latest, maskedRequestJson: summaries.get(latest.id)?.meta });
    if (!latest) return { ...fact, review, latestEvidence: null };
    const ports=groups?.get(fact.id);
    return { ...fact, review, latestEvidence: latest, ...(ports && {ports}) };
  });

  return NextResponse.json({
    facts: items,
    total,
    page: pagination.page,
    pageSize: pagination.pageSize,
    totalPages: pagination.totalPages,
    pagination,
  });
}
