import {healthEndpoint} from "@/lib/endpoint-kind";
import {businessVisit} from "@/lib/health-checks";
import {attackOrigin} from "@/lib/attack-origin";
import { Prisma } from "@prisma/client";
import { countedErrors, serverErrorPairs } from "@/lib/server-error-pairs";
import { requireReadSession } from "@/lib/api-auth";
import { assignEndpoint, businessRule } from "@/lib/business";
import { businessEndpoints } from "@/lib/business-traffic";
import { ACTIONABLE_FACT_WHERE } from "@/lib/fact-eligibility";
import prisma from "@/lib/prisma";

type Traffic = {
  requests: number;
  known: number;
  failures: number;
  success: number;
  redirect: number;
  clientErrors: number;
  sensitive: number;
  bytes: number;
};

const empty = () => ({ requests: 0, known: 0, failures: 0, sensitive: 0, bytes: 0, risks: 0 });

export async function GET(req: Request) {
  const auth = await requireReadSession(req);
  if (!auth.ok) return auth.response;
  const params = new URL(req.url).searchParams;
  const business = params.get("business"), hours = params.get("hours");
  const headers = { "Cache-Control": "no-store" };
  if (!business && hours === null) {
    const businesses = await prisma.businessSystem.findMany({ orderBy: { name: "asc" }, select: { id: true, name: true } });
    return Response.json({ businesses }, { headers });
  }
  if (!hours || !["1", "24", "168"].includes(hours)) return Response.json({ error: "请选择统计时段" }, { status: 400 });

  const allSystems = business
    ? await prisma.businessSystem.findMany({
        select: {
          id: true,
          name: true,
          owner: true,
          environment: true,
          importance: true,
          rules: true,
          _count: { select: { devices: true, agents: true, monitors: true } },
        },
      })
    : [];
  const parsedSystems = allSystems.map(s => ({ id: s.id, rules: businessRule.array().parse(s.rules) }));
  const targetSystem = business ? allSystems.find(s => s.id === business) : undefined;
  if (business && !targetSystem) return Response.json({ error: "业务系统不存在" }, { status: 404 });

  const hoursNum = Number(hours);
  const now = new Date();
  const since = new Date(+now - hoursNum * 3600000);
  const pairs = await serverErrorPairs(prisma, since, now);
  const [endpoints, traffic, facts, openIncidents] = await Promise.all([
    businessEndpoints(prisma),
    prisma.$queryRaw<(Traffic & { endpointId: string })[]>`
      SELECT "endpointId",
        count(*)::int requests,
        count("httpStatus")::int known,
        count(*) FILTER (WHERE "httpStatus" BETWEEN 200 AND 299)::int success,
        count(*) FILTER (WHERE "httpStatus" BETWEEN 300 AND 399)::int redirect,
        count(*) FILTER (WHERE "httpStatus" BETWEEN 400 AND 499)::int "clientErrors",
        count(*) FILTER (WHERE "httpStatus" BETWEEN 500 AND 599)::int failures,
        count(*) FILTER (WHERE sensitive>0)::int sensitive,
        coalesce(sum(bytes), 0)::float8 bytes
      FROM "ApiVisit" v WHERE ${businessVisit} AND "occurredAt">${since} AND "occurredAt"<=${now} ${countedErrors(pairs)} GROUP BY 1`,
    prisma.riskFact.groupBy({ by: ["endpointId"], where: { ...ACTIONABLE_FACT_WHERE, lastSeenAt: { gt: since, lte: now } }, _count: true }),
    prisma.incident.count({ where: { stage: { not: "closed" }, ...(business ? { businessId: business } : {}) } }),
  ]);

  const visits = new Map(traffic.map(v => [v.endpointId, v]));
  const risks = new Map(facts.map(f => [f.endpointId, f._count]));
  const groups = new Map<string, ReturnType<typeof empty> & { path: string }>();
  const total = empty();
  const statusCodes = { success: 0, redirect: 0, clientErrors: 0, failures: 0, other: 0 };
  const matchedEndpointIds: string[] = [];
  const matchedHosts = new Set<string>();
  const matchedLogicalApis = new Set<string>();

  for (const e of endpoints) {
    if (business && assignEndpoint(e, parsedSystems).id !== business) continue;
    matchedEndpointIds.push(e.id);
    matchedHosts.add(e.host);
    if(!healthEndpoint(e))matchedLogicalApis.add(e.logicalId);

    const v = visits.get(e.id);
    const count = risks.get(e.id) ?? 0;
    if (!v && !count) continue;
    const port = e.routeScope > 0 ? ":" + e.routeScope : "";
    const row = groups.get(e.logicalId) ?? { ...empty(), path: e.method + " " + e.host + port + e.normalizedPath };
    groups.set(e.logicalId, row);
    for (const item of [total, row]) {
      item.risks += count;
      if (v) {
        item.requests += v.requests;
        item.known += v.known;
        item.failures += v.failures;
        item.sensitive += v.sensitive;
        item.bytes += v.bytes;
      }
    }
    if (v) {
      statusCodes.success += v.success;
      statusCodes.redirect += v.redirect;
      statusCodes.clientErrors += v.clientErrors;
      statusCodes.failures += v.failures;
    }
  }
  statusCodes.other = Math.max(
    0,
    total.requests - statusCodes.success - statusCodes.redirect - statusCodes.clientErrors - statusCodes.failures,
  );

  // Time-bucketed trend & attack histogram scoped to the selected business/period
  const slots = hoursNum === 1 ? 60 : hoursNum === 24 ? 24 : 28;
  const bucketMs = (hoursNum * 3600000) / slots;
  const bucketSec = bucketMs / 1000;
  const trend = Array.from({ length: slots }, (_, i) => ({
    at: +since + i * bucketMs,
    requests: 0,
    failures: 0,
    bytes: 0,
    sensitive: 0,
  }));
  const attackBuckets = Array.from({ length: slots }, (_, i) => ({
    at: +since + i * bucketMs,
    attempts: 0,
    blocked: 0,
    impacts: 0,
  }));

  if (matchedEndpointIds.length > 0) {
    const endpointFilter = business
      ? Prisma.sql`AND "endpointId" IN (${Prisma.join(matchedEndpointIds)})`
      : Prisma.empty;
    const trendRows = await prisma.$queryRaw<{ slot: number; requests: number; failures: number; sensitive: number; bytes: number }[]>`
      SELECT LEAST(${slots - 1}, GREATEST(0, floor(extract(epoch FROM ("occurredAt" - ${since}::timestamp)) / ${bucketSec})::int)) AS slot,
        count(*)::int requests,
        count(*) FILTER (WHERE "httpStatus" BETWEEN 500 AND 599)::int failures,
        count(*) FILTER (WHERE sensitive>0)::int sensitive,
        coalesce(sum(bytes), 0)::float8 bytes
      FROM "ApiVisit" v
      WHERE ${businessVisit} AND "occurredAt">${since} AND "occurredAt"<=${now} ${endpointFilter} ${countedErrors(pairs)}
      GROUP BY 1`;
    for (const r of trendRows) {
      if (trend[r.slot]) {
        trend[r.slot].requests = r.requests;
        trend[r.slot].failures = r.failures;
        trend[r.slot].sensitive = r.sensitive;
        trend[r.slot].bytes = r.bytes;
      }
    }
  }

  const hosts = [...matchedHosts];
  if (!business || hosts.length > 0) {
    const hostFilter = business
      ? Prisma.sql`AND a.host IN (${Prisma.join(hosts)})`
      : Prisma.empty;
    const attackRows = await prisma.$queryRaw<{ slot: number; attempts: number; blocked: number; impacts: number }[]>`
      SELECT LEAST(${slots - 1}, GREATEST(0, floor(extract(epoch FROM (o."occurredAt" - ${since}::timestamp)) / ${bucketSec})::int)) AS slot,
        count(*) FILTER (WHERE o.outcome='attempt')::int AS attempts,
        count(*) FILTER (WHERE o.outcome='blocked')::int AS blocked,
        count(*) FILTER (WHERE o.outcome='impact')::int AS impacts
      FROM "AttackObservation" o
      JOIN "Asset" a ON a.id = o."assetId"
      WHERE NOT a."inventoryExcluded" ${attackOrigin()} AND o."occurredAt">${since} AND o."occurredAt"<=${now} ${hostFilter}
      GROUP BY 1`;
    for (const r of attackRows) {
      if (attackBuckets[r.slot]) {
        attackBuckets[r.slot].attempts = r.attempts;
        attackBuckets[r.slot].blocked = r.blocked;
        attackBuckets[r.slot].impacts = r.impacts;
      }
    }
  }

  const attacks = {
    attempts: attackBuckets.reduce((n, b) => n + b.attempts, 0),
    blocked: attackBuckets.reduce((n, b) => n + b.blocked, 0),
    impacts: attackBuckets.reduce((n, b) => n + b.impacts, 0),
    total: 0,
    buckets: attackBuckets,
  };
  attacks.total = attacks.attempts + attacks.blocked + attacks.impacts;

  const rows = [...groups.values()];
  const operation = rows.filter(r => r.requests).sort((a, b) => b.requests - a.requests).slice(0, 10);
  const security = rows.filter(r => r.risks || r.sensitive).sort((a, b) => b.risks - a.risks || b.sensitive - a.sensitive).slice(0, 10);

  return Response.json({
    total,
    operation,
    security,
    trend,
    bucketMs,
    statusCodes,
    attacks,
    openIncidents,
    apiCount: matchedLogicalApis.size,
    businessInfo: targetSystem
      ? {
          name: targetSystem.name,
          owner: targetSystem.owner,
          environment: targetSystem.environment,
          importance: targetSystem.importance,
          hostCount: targetSystem._count.devices + targetSystem._count.agents,
          monitorCount: targetSystem._count.monitors,
        }
      : null,
    at: now,
  }, { headers });
}
