import {healthEndpointSql} from "@/lib/health-checks";
import { visibleFields } from "@/lib/field-review";
import { isIP } from "node:net";
import { NextResponse } from "next/server";
import { routeMap } from "@/lib/api-routing";
import { inventoryScope, packetCoverage } from "@/lib/packet-coverage";
import { logicalPage } from "@/lib/api-inventory";
import type { Prisma } from "@prisma/client";
import prisma from "@/lib/prisma";
import { resourceLabels } from "@/lib/endpoint-kind";
import { jsonError, requireReadSession } from "@/lib/api-auth";
import { buildPaginationMeta, parsePaginationParams } from "@/lib/pagination";
import { ACTIONABLE_FACT_WHERE } from "@/lib/fact-eligibility";

export async function GET(req: Request) {
  const auth = await requireReadSession(req);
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

  const view = searchParams.get("view") ?? "summary";
  if(view==="summary" && searchParams.get("pending")==="1"){
    where.endpoints={some:{sensitiveFields:{some:{reviewState:"pending"}}}};
  }
  if (view === "endpoint-options") {
    const endpoints = await prisma.apiEndpoint.findMany({
      where: { resourceKind: "api", asset: { inventoryExcluded: false },
        ...(search ? { OR: [
          { normalizedPath: { contains: search, mode: "insensitive" } },
          { asset: { host: { contains: search, mode: "insensitive" } } },
        ] } : {}),
      },
      orderBy: [{ lastSeenAt: "desc" }, { id: "asc" }], skip, take,
      select: { id: true, method: true, normalizedPath: true, asset: { select: { host: true } } },
    });
    return NextResponse.json({ endpoints });
  }
  if (view === "options") {
    const assets = await prisma.asset.findMany({
      where, orderBy: [{ lastSeenAt: "desc" }, { id: "asc" }], skip, take,
      select: { id: true, serviceName: true, host: true },
    });
    return NextResponse.json({ assets });
  }
  const details = {
    sensitiveFields: { where:visibleFields,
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
  } satisfies Prisma.ApiEndpointInclude;

  if (view === "resources") {
    const assetId = searchParams.get("assetId");
    const resourceKind = searchParams.get("kind") ?? "api";
    if (!assetId || assetId.length > 128 || !Object.hasOwn(resourceLabels, resourceKind)) {
      return jsonError("无效的资产或资源类别");
    }
    const packetFilter=searchParams.get("packet");
    if(packetFilter&&!["ready","logs","waiting","off","related"].includes(packetFilter))return jsonError("无效的报文筛选");
    const usage=searchParams.get("usage")??"business";
    if(!["business","health","all"].includes(usage))return jsonError("接口类型无效");
    const api=resourceKind==="api";
    const map=api&&searchParams.get("physical")!=="1"?await routeMap(prisma,assetId):null;
    const business=searchParams.get("business")??"",path=searchParams.get("path")?.trim()??"";
    if(business.length>100||path.length>1024)return jsonError("接口筛选条件过长");
    // Only an explicit packet filter (including "all") needs asset-wide packet statistics.
    const coverage=api && packetFilter!==null ? await packetCoverage(assetId,!map,packetFilter,business,path,undefined,usage) : null;
    const scope=coverage??(api?await inventoryScope(assetId,!map,business,path,usage):null);
    const overview={coverage:coverage?.counts,businesses:scope?.businesses,riskCount:coverage?.riskCount};
    const pageStates=async(ids:string[])=>coverage?.states??(api&&ids.length
      ?(await packetCoverage(assetId,!map,null,business,path,ids)).states:undefined);
    if(map){
      const result=await logicalPage(assetId,map,searchParams,page,pageSize,scope?.ids);
      const states=await pageStates(result.rows.flatMap(row=>row.members.map(m=>m.id)));
      return NextResponse.json({...result,...overview,
        rows:result.rows.map(row=>({...row,packet:states?.get(row.id)}))});
    }
    const filter = {
      ...(scope?.ids&&{id:{in:scope.ids}}),
      assetId, resourceKind, asset: { inventoryExcluded: false },
      ...(resourceKind === "api" && searchParams.get("sensitive") === "1" ? { sensitiveFields: { some: visibleFields } } : {}),
      ...(resourceKind === "api" && searchParams.get("shadow") === "1" ? { isShadow: true } : {}),
    };
    const total = await prisma.apiEndpoint.count({ where: filter });
    const pagination = buildPaginationMeta(total, page, pageSize);
    const rows = total ? await prisma.apiEndpoint.findMany({
      where: filter, orderBy: [{ lastSeenAt: "desc" }, { id: "asc" }],
      skip: (pagination.page - 1) * pageSize, take,
      select: {
        id: true, method: true, normalizedPath: true, observedPort: true, authType: true,
        isShadow: true, hitCount: true, lastSeenAt: true, ...details,
      },
    }) : [];
    const states=await pageStates(rows.map(row=>row.id));
    return NextResponse.json({ pagination, ...overview, rows: rows.map(({_count, ...row}) => ({
      ...row, packet:states?.get(row.id), activeRiskFactsCount: _count.riskFacts,
    })) });
  }

  const loadPage = (offset: number) => prisma.asset.findMany({
    where, orderBy: [{ lastSeenAt: "desc" }, { id: "asc" }], skip: offset, take,
    include: { _count: { select: { riskFacts: { where: ACTIONABLE_FACT_WHERE } } } },
  });
  const [total, initialAssets] = await Promise.all([prisma.asset.count({ where }), loadPage(skip)]);
  const pagination = buildPaginationMeta(total, page, pageSize);
  const assets = total > 0 && page > pagination.totalPages
    ? await loadPage((pagination.page - 1) * pagination.pageSize)
    : initialAssets;

  const counts = new Map<string, Record<string, number>>();
  const pending=new Map<string,number>();
  if (assets.length) {
    const reviews=await prisma.$queryRaw<{assetId:string;total:number}[]>`
      SELECT e."assetId",count(*)::int AS total FROM "SensitiveField" f JOIN "ApiEndpoint" e ON e.id=f."endpointId"
      WHERE f."reviewState"='pending' AND e."assetId"=ANY(${assets.map(a=>a.id)}::text[]) GROUP BY 1`;
    for(const r of reviews)pending.set(r.assetId,r.total);
    const logical=await prisma.$queryRaw<{assetId:string;total:number;health:number;shadow:number}[]>`
      SELECT i."assetId",count(DISTINCT i."logicalId")::int AS total,
        count(DISTINCT i."logicalId") FILTER (WHERE ${healthEndpointSql})::int AS health,
        count(DISTINCT i."logicalId") FILTER (WHERE e."isShadow" AND NOT ${healthEndpointSql})::int AS shadow
      FROM "ApiIdentity" i JOIN "ApiEndpoint" e ON e.id=i.id
      WHERE i."assetId"=ANY(${assets.map(a=>a.id)}::text[]) GROUP BY 1`;
    for(const row of logical) counts.set(row.assetId,{api:row.total-row.health,health:row.health,shadow:row.shadow});
    const groups = await prisma.apiEndpoint.groupBy({
      by: ["assetId", "resourceKind", "isShadow"],
      where: { assetId: { in: assets.map(a => a.id) },resourceKind:{not:"api"} },
      _count: { id: true },
    });
    for (const group of groups) {
      const entry = counts.get(group.assetId) ?? {};
      entry[group.resourceKind] = (entry[group.resourceKind] ?? 0) + group._count.id;
      if (group.resourceKind === "api" && group.isShadow) entry.shadow = group._count.id;
      counts.set(group.assetId, entry);
    }
  }

  const items = assets.map((asset) => {
    const resourceCounts = counts.get(asset.id) ?? {};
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
      endpointsCount: resourceCounts.api ?? 0,
      shadowEndpointsCount: resourceCounts.shadow ?? 0,
      resourceCounts, pendingFields: pending.get(asset.id) ?? 0,
      activeRiskFactsCount: asset._count.riskFacts,
      endpoints: [],
      otherResources: [],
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
