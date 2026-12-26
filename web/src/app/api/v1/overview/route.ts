import {healthEndpointSql} from "@/lib/health-checks";
import { apiTotals } from "@/lib/api-routing";
import { NextResponse } from "next/server";
import prisma from "@/lib/prisma";
import { requireReadSession } from "@/lib/api-auth";
import { evaluateWhitelistHealth, hasLocalOverride } from "@/lib/governance";
import { RISK_EVIDENCE_WHERE, ACTIONABLE_FACT_WHERE, ELIGIBLE_FACT_WHERE } from "@/lib/fact-eligibility";

const LEVEL_WEIGHT: Record<string, number> = {
  L4: 4,
  L3: 3,
  L2: 2,
  L1: 1,
};
const SEVERITY_WEIGHT: Record<string, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
};

function formatUtcDateKey(date: Date): string {
  return date.toISOString().slice(0, 10);
}

export async function GET(req: Request) {
  const auth = await requireReadSession(req);
  if (!auth.ok) return auth.response;

  const shadowCount = () => prisma.asset.count({ where: { inventoryExcluded: false, status: "shadow" } });
  const factCount = () => prisma.riskFact.count({ where: ACTIONABLE_FACT_WHERE });
  if (new URL(req.url).searchParams.get("summary") === "1") {
    const [shadowAssets, openFactsTotal] = await Promise.all([shadowCount(), factCount()]);
    return NextResponse.json({ kpi: { shadowAssets, openFactsTotal } });
  }

  const now = new Date();
  const onlineSince = new Date(now.getTime() - 2 * 60 * 1000);

  // Build 7-day bucket keys (today - 6 days .. today in UTC)
  const startOfTodayUtc = Date.UTC(
    now.getUTCFullYear(),
    now.getUTCMonth(),
    now.getUTCDate()
  );
  const sevenDaysStart = new Date(startOfTodayUtc - 6 * 24 * 60 * 60 * 1000);
  const trendMap = new Map<
    string,
    { date: string; newFacts: number; evidences: number }
  >();
  for (let i = 6; i >= 0; i--) {
    const day = new Date(startOfTodayUtc - i * 24 * 60 * 60 * 1000);
    const key = formatUtcDateKey(day);
    trendMap.set(key, { date: key, newFacts: 0, evidences: 0 });
  }

  const [
    assetsTotal,
    shadowAssets,
    {total:endpointsTotal,shadow:shadowEndpoints},
    openFactsTotal,
    criticalHighFacts,
    reopenedFacts,
    onlineAgents,
    priorityFacts,
    allSensitiveFields,
    recentFacts,
    recentEvidences,
    activeSeverityGroups,
    allStatusGroups,
    authGroups,
    assetsWithStats,
    rulesWithFacts,
    allWhitelists,
    allRulesGovernance,
  ] = await Promise.all([
    prisma.asset.count({ where: { inventoryExcluded: false } }),
    shadowCount(),
    apiTotals(prisma),
    factCount(),
    prisma.riskFact.count({
      where: {
        ...ACTIONABLE_FACT_WHERE,
        severity: { in: ["critical", "high"] },
      },
    }),
    prisma.riskFact.count({
      where: {
        ...ELIGIBLE_FACT_WHERE,
        status: "reopened",
      },
    }),
    prisma.agentNode.count({
      where: {
        status: "active",
        lastHeartbeatAt: { gte: onlineSince },
      },
    }),
    prisma.riskFact.findMany({
      where: ACTIONABLE_FACT_WHERE,
      orderBy: [{ priorityScore: "desc" }, { lastSeenAt: "desc" }],
      take: 10,
      include: {
        asset: {
          select: {
            id: true,
            host: true,
            serviceName: true,
            environment: true,
            exposure: true,
            status: true,
          },
        },
        endpoint: {
          select: {
            id: true,
            method: true,
            normalizedPath: true,
            authType: true,
            isShadow: true,
          },
        },
        rule: {
          select: {
            id: true,
            code: true,
            name: true,
            severity: true,
            owaspApiTag: true,
            inTheWild: true,
          },
        },
      },
    }),
    prisma.$queryRaw<{assetId:string;endpointId:string;dataType:string;level:string;hitCount:number}[]>`
      SELECT e."assetId",coalesce(i."logicalId",e.id) AS "endpointId",s."dataType",max(s.level) AS level,
        sum(s."hitCount")::float8 AS "hitCount"
      FROM "SensitiveField" s JOIN "ApiEndpoint" e ON e.id=s."endpointId" LEFT JOIN "ApiIdentity" i ON i.id=e.id
      WHERE s."reviewState" IN ('active','confirmed')
      GROUP BY 1,2,3,s.direction,s."jsonPath"`,
    prisma.riskFact.findMany({
      where: {
        ...ELIGIBLE_FACT_WHERE,
        firstSeenAt: { gte: sevenDaysStart },
      },
      select: { firstSeenAt: true },
    }),
    prisma.factEvidence.findMany({
      where: {
        occurredAt: { gte: sevenDaysStart },
        ...RISK_EVIDENCE_WHERE,
        fact: ELIGIBLE_FACT_WHERE,
      },
      select: { occurredAt: true },
    }),
    prisma.riskFact.groupBy({
      by: ["severity"],
      where: ACTIONABLE_FACT_WHERE,
      _count: { _all: true },
    }),
    prisma.riskFact.groupBy({
      by: ["status"],
      where: ELIGIBLE_FACT_WHERE,
      _count: { _all: true },
    }),
    prisma.$queryRaw<{assetId:string;authType:string;shadow:boolean}[]>`
      SELECT i."assetId",CASE WHEN count(DISTINCT e."authType")>1 THEN 'mixed' ELSE min(e."authType") END AS "authType",
        bool_or(e."isShadow") shadow
      FROM "ApiIdentity" i JOIN "Asset" a ON a.id=i."assetId" JOIN "ApiEndpoint" e ON e.id=i.id
      WHERE NOT a."inventoryExcluded" AND NOT ${healthEndpointSql} GROUP BY 1,i."logicalId"`,
    prisma.asset.findMany({
      where: { inventoryExcluded: false },
      select: {
        id: true,
        host: true,
        serviceName: true,
        status: true,
        exposure: true,
        riskFacts: {
          where: ACTIONABLE_FACT_WHERE,
          select: {
            severity: true,
            priorityScore: true,
          },
        },
      },
    }),
    prisma.riskRule.findMany({
      where: { riskFacts: { some: ELIGIBLE_FACT_WHERE } },
      select: {
        code: true,
        name: true,
        severity: true,
        owaspApiTag: true,
        inTheWild: true,
        riskFacts: {
          where: ELIGIBLE_FACT_WHERE,
          select: {
            occurrenceCount: true,
          },
        },
      },
    }),
    prisma.ingestWhitelist.findMany({
      select: {
        status: true,
        expiresAt: true,
        hitCount: true,
        lastHitAt: true,
        createdAt: true,
      },
    }),
    prisma.riskRule.findMany({
      where: {category:{not:"external_retired"}},
      select: {
        mode: true,
        localOverrideJson: true,
      },
    }),
  ]);

  // Aggregate sensitiveDistribution by (dataType, level)
  const distMap = new Map<
    string,
    {
      dataType: string;
      level: string;
      endpoints: Set<string>;
      fieldCount: number;
      totalHits: number;
    }
  >();

  for (const field of allSensitiveFields) {
    const key = `${field.dataType}::${field.level}`;
    let entry = distMap.get(key);
    if (!entry) {
      entry = {
        dataType: field.dataType,
        level: field.level,
        endpoints: new Set<string>(),
        fieldCount: 0,
        totalHits: 0,
      };
      distMap.set(key, entry);
    }
    entry.endpoints.add(field.endpointId);
    entry.fieldCount += 1;
    entry.totalHits += field.hitCount;
  }

  const sensitiveDistribution = Array.from(distMap.values())
    .map((entry) => ({
      dataType: entry.dataType,
      level: entry.level,
      endpointCount: entry.endpoints.size,
      fieldCount: entry.fieldCount,
      totalHits: entry.totalHits,
    }))
    .sort((a, b) => {
      const levelDiff =
        (LEVEL_WEIGHT[b.level] ?? 0) - (LEVEL_WEIGHT[a.level] ?? 0);
      if (levelDiff !== 0) return levelDiff;
      return b.totalHits - a.totalHits;
    });

  // Aggregate 7-day trend
  for (const f of recentFacts) {
    const key = formatUtcDateKey(f.firstSeenAt);
    const bucket = trendMap.get(key);
    if (bucket) bucket.newFacts += 1;
  }
  for (const e of recentEvidences) {
    const key = formatUtcDateKey(e.occurredAt);
    const bucket = trendMap.get(key);
    if (bucket) bucket.evidences += 1;
  }

  // Aggregate severityBreakdown (active facts)
  const severityBreakdown = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
  };
  for (const row of activeSeverityGroups) {
    if (row.severity === "critical") severityBreakdown.critical = row._count._all;
    else if (row.severity === "high") severityBreakdown.high = row._count._all;
    else if (row.severity === "medium") severityBreakdown.medium = row._count._all;
    else if (row.severity === "low") severityBreakdown.low = row._count._all;
  }

  // Aggregate statusBreakdown (all facts)
  const statusBreakdown = {
    open: 0,
    reopened: 0,
    confirmed: 0,
    fixed: 0,
    false_positive: 0,
    accepted: 0,
    observing: 0,
  };
  for (const row of allStatusGroups) {
    if (row.status === "open") statusBreakdown.open = row._count._all;
    else if (row.status === "reopened") statusBreakdown.reopened = row._count._all;
    else if (row.status === "confirmed") statusBreakdown.confirmed = row._count._all;
    else if (row.status === "fixed") statusBreakdown.fixed = row._count._all;
    else if (row.status === "false_positive")
      statusBreakdown.false_positive = row._count._all;
    else if (row.status === "accepted") statusBreakdown.accepted = row._count._all;
    else if (row.status === "observing") statusBreakdown.observing = row._count._all;
  }

  // Aggregate governanceSummary (whitelist TTL/drift/zombie + rule observe/override)
  const nowMs = now.getTime();
  let expiringWhitelists = 0;
  let expiredWhitelists = 0;
  let driftedWhitelists = 0;
  let zombieWhitelists = 0;

  for (const wl of allWhitelists) {
    const health = evaluateWhitelistHealth(wl, nowMs);
    if (wl.status === "drifted") driftedWhitelists += 1;
    if (health.isExpired) expiredWhitelists += 1;
    if (health.isExpiringSoon) expiringWhitelists += 1;
    if (health.isZombie) zombieWhitelists += 1;
  }

  let observeRulesCount = 0;
  let overriddenRulesCount = 0;
  for (const rule of allRulesGovernance) {
    if (rule.mode === "observe") observeRulesCount += 1;
    if (hasLocalOverride(rule.localOverrideJson)) overriddenRulesCount += 1;
  }

  const governanceSummary = {
    expiringWhitelists,
    expiredWhitelists,
    driftedWhitelists,
    zombieWhitelists,
    observeRulesCount,
    observingFactsCount: statusBreakdown.observing,
    overriddenRulesCount,
  };

  // Aggregate authBreakdown by ApiEndpoint.authType
  const sensitiveFieldsTotal=allSensitiveFields.length;
  const byAsset=new Map<string,{total:number;shadow:number;fields:number}>();
  const authCounts=new Map<string,number>();
  for(const row of authGroups) {
    const counts=byAsset.get(row.assetId) ?? {total:0,shadow:0,fields:0};
    counts.total++;
    if(row.shadow) counts.shadow++;
    byAsset.set(row.assetId,counts);
    authCounts.set(row.authType,(authCounts.get(row.authType)??0)+1);
  }
  for(const row of allSensitiveFields) {
    const counts=byAsset.get(row.assetId);
    if(counts) counts.fields++;
  }
  const authBreakdown = Array.from(authCounts,([authType,count])=>({authType,count}))
    .sort((a, b) => {
      if (b.count !== a.count) return b.count - a.count;
      if (a.authType === "none") return -1;
      if (b.authType === "none") return 1;
      return a.authType.localeCompare(b.authType);
    });

  // Aggregate topRiskyAssets (Top 5 sorted by critical/high facts & max priority)
  const topRiskyAssets = assetsWithStats
    .map((asset) => {
      const counts=byAsset.get(asset.id);
      const endpointCount=counts?.total??0;
      const shadowEndpointCount=counts?.shadow??0;
      const sensitiveFieldCount=counts?.fields??0;
      const openFactsCount = asset.riskFacts.length;
      let criticalHighCount = 0;
      let maxPriority = 0;
      for (const fact of asset.riskFacts) {
        if (fact.severity === "critical" || fact.severity === "high") {
          criticalHighCount += 1;
        }
        if (fact.priorityScore > maxPriority) {
          maxPriority = fact.priorityScore;
        }
      }

      return {
        id: asset.id,
        host: asset.host,
        serviceName: asset.serviceName,
        status: asset.status,
        exposure: asset.exposure,
        endpointCount,
        shadowEndpointCount,
        openFactsCount,
        sensitiveFieldCount,
        maxPriority,
        _criticalHighCount: criticalHighCount,
      };
    })
    .sort((a, b) => {
      if (b._criticalHighCount !== a._criticalHighCount) {
        return b._criticalHighCount - a._criticalHighCount;
      }
      if (b.maxPriority !== a.maxPriority) {
        return b.maxPriority - a.maxPriority;
      }
      if (b.openFactsCount !== a.openFactsCount) {
        return b.openFactsCount - a.openFactsCount;
      }
      if (b.sensitiveFieldCount !== a.sensitiveFieldCount) {
        return b.sensitiveFieldCount - a.sensitiveFieldCount;
      }
      if (b.shadowEndpointCount !== a.shadowEndpointCount) {
        return b.shadowEndpointCount - a.shadowEndpointCount;
      }
      return b.endpointCount - a.endpointCount;
    })
    .slice(0, 5)
    .map(({ _criticalHighCount: _, ...rest }) => rest);

  // Aggregate ruleHitBreakdown (Top 6 rules)
  const ruleHitBreakdown = rulesWithFacts
    .map((rule) => {
      const factCount = rule.riskFacts.length;
      let totalOccurrences = 0;
      for (const fact of rule.riskFacts) {
        totalOccurrences += fact.occurrenceCount;
      }
      return {
        code: rule.code,
        name: rule.name,
        severity: rule.severity,
        owaspApiTag: rule.owaspApiTag,
        inTheWild: rule.inTheWild,
        factCount,
        totalOccurrences,
      };
    })
    .sort((a, b) => {
      if (b.factCount !== a.factCount) return b.factCount - a.factCount;
      if (b.totalOccurrences !== a.totalOccurrences) {
        return b.totalOccurrences - a.totalOccurrences;
      }
      return (
        (SEVERITY_WEIGHT[b.severity] ?? 0) - (SEVERITY_WEIGHT[a.severity] ?? 0)
      );
    })
    .slice(0, 6);

  return NextResponse.json({
    kpi: {
      assetsTotal,
      shadowAssets,
      endpointsTotal,
      shadowEndpoints,
      openFactsTotal,
      criticalHighFacts,
      reopenedFacts,
      sensitiveFieldsTotal,
      onlineAgents,
    },
    assetsTotal,
    shadowAssets,
    endpointsTotal,
    shadowEndpoints,
    openFactsTotal,
    criticalHighFacts,
    reopenedFacts,
    sensitiveFieldsTotal,
    onlineAgents,
    priorityFacts,
    sensitiveDistribution,
    recentTrend: Array.from(trendMap.values()),
    severityBreakdown,
    statusBreakdown,
    authBreakdown,
    topRiskyAssets,
    ruleHitBreakdown,
    governanceSummary,
  });
}
