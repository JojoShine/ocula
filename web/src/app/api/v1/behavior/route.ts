import {businessVisit,healthVisit} from "@/lib/health-checks";
import {healthEndpoint} from "@/lib/endpoint-kind";
import { countedErrors,serverErrorPairs } from "@/lib/server-error-pairs";
import { Prisma } from "@prisma/client";
import { comparable,learningGate } from "@/lib/baseline-admission";
import { apiPeers, routeMap } from "@/lib/api-routing";
import { NextResponse } from "next/server";
import { jsonError, requireReadSession } from "@/lib/api-auth";
import { baseline, DAY } from "@/lib/behavior-rules";
import { windowReference } from "@/lib/behavior";
import { ipLocation } from "@/lib/ip-location";
import { ELIGIBLE_FACT_WHERE } from "@/lib/fact-eligibility";
import { parsePaginationParams } from "@/lib/pagination";
import prisma from "@/lib/prisma";

export async function GET(req: Request) {
  const auth = await requireReadSession(req);
  if (!auth.ok) return auth.response;
  const params = new URL(req.url).searchParams;
  const endpointId = params.get("endpointId");
  const usage=params.get("usage")??"business";
  if(!["business","health"].includes(usage))return jsonError("访问类型无效");
  const health=usage==="health";
  const days = Number(params.get("days") || 1);
  const page = Number(params.get("page") || 1);
  if (![1, 7, 30].includes(days) || !Number.isInteger(page) || page < 1 || page > 100000) return jsonError("无效的时间范围或页码");
  const focus=params.get("focus")??"all";
  if(!["all","anomalies","sensitive"].includes(focus))return jsonError("无效的行为筛选");
  const now = new Date();
  const since = new Date(+now - days * DAY);
  const pairs=health?new Map<string,string>():await serverErrorPairs(prisma,since,now);
  if (!endpointId) {
    const { take, skip } = parsePaginationParams(params, { defaultPageSize: 12, maxPageSize: 50 });
    const search = (params.get("q") || "").trim().slice(0, 128);
    const condition=focus==="anomalies"?Prisma.sql`anomalies>0`:focus==="sensitive"?Prisma.sql`sensitive>0`:Prisma.sql`true`;
    const [list] = await prisma.$queryRaw<{endpoints:unknown[];summary:{all:number;anomalies:number;sensitive:number}}[]>`
      WITH visits AS MATERIALIZED (
        SELECT "endpointId",count(*) AS requests,sum(jsonb_array_length(alerts)) AS anomalies, count(*) FILTER(WHERE sensitive>0) AS sensitive
        FROM "ApiVisit" v WHERE ${health?healthVisit:businessVisit} AND "occurredAt" > ${since} ${countedErrors(pairs)} AND "occurredAt" <= ${now}
        GROUP BY "endpointId"
      ), grouped AS (
      SELECT i."logicalId" AS id,i.method,i."normalizedPath",CASE WHEN i.scope=-1 THEN 0 ELSE i.scope END AS "observedPort",
        a.host,sum(v.requests)::int AS requests,sum(v.anomalies)::int AS anomalies,sum(v.sensitive)::int AS sensitive
      FROM visits v JOIN "ApiIdentity" i ON i.id=v."endpointId" JOIN "Asset" a ON a.id=i."assetId"
      WHERE NOT a."inventoryExcluded" AND a.exposure <> 'internal'
        ${search?Prisma.sql`AND strpos(lower(i.method || ' ' || a.host || i."normalizedPath"), lower(${search})) > 0`:Prisma.empty}
      GROUP BY i."logicalId",i.method,i."normalizedPath",i.scope,a.host
      ), paged AS (
        SELECT *, count(*) OVER()::int AS total FROM grouped WHERE ${condition}
        ORDER BY ${focus==="sensitive"?Prisma.sql`sensitive DESC,`:Prisma.empty} anomalies DESC, requests DESC, id
        LIMIT ${take} OFFSET ${skip}
      )
      SELECT json_build_object('all',count(*),'anomalies',count(*) FILTER(WHERE anomalies>0),
        'sensitive',count(*) FILTER(WHERE sensitive>0)) summary,
        coalesce((SELECT json_agg(paged) FROM paged),'[]'::json) endpoints FROM grouped`;
    return NextResponse.json(list??{endpoints:[]});
  }
  const endpoint = await prisma.apiEndpoint.findFirst({ where: { id: endpointId, resourceKind: "api",
    asset: { inventoryExcluded: false, exposure: { not: "internal" } } },
    select: { assetId:true,method:true,normalizedPath:true } });
  if (!endpoint) return jsonError("接口不存在", 404);
  // Mapped peers share the same method and path. Avoid scanning all routes for one API.
  const dedicated=healthEndpoint(endpoint);
  const ids=dedicated&&!health?[]:await apiPeers(prisma,endpointId);
  const trafficClass=health?"health":{not:"health"};
  const visitFilter=dedicated?Prisma.empty:health?Prisma.sql`AND v."trafficClass"='health'`:Prisma.sql`AND v."trafficClass"<>'health'`;
  const where = { ...(dedicated?{}:{trafficClass}), endpointId:{in:ids}, occurredAt: { gt: since, lte: now } };
  const step = days === 1 ? DAY / 24 : days === 7 ? DAY / 4 : DAY;
  const [summary, buckets, ips, actors, events, facts, ref, span, breakdown, agents, mapping] = await Promise.all([
    prisma.$queryRaw<{ requests: number; actorCount: number; bytes: number; sensitive: number; distinct: number; incomplete: boolean; current: number }[]>`
      WITH visits AS (SELECT * FROM "ApiVisit" v WHERE "endpointId"=ANY(${ids}::text[]) ${visitFilter} ${countedErrors(pairs)} AND "occurredAt" > ${since} AND "occurredAt" <= ${now})
      SELECT count(*)::int requests, count(DISTINCT actor)::int "actorCount", coalesce(sum(bytes),0)::float8 bytes,
        coalesce(sum(sensitive),0)::float8 sensitive, coalesce(bool_or(incomplete),false) incomplete,
        (SELECT count(DISTINCT h)::int FROM visits, unnest(hashes) h) AS "distinct",
        count(*) FILTER (WHERE ${comparable} AND "occurredAt" > ${new Date(+now - 300000)})::int AS current FROM visits v`,
    prisma.$queryRaw<{ idx: number; n: number; normal:number; abnormal:boolean }[]>`
      SELECT floor(extract(epoch FROM (${now}::timestamp - "occurredAt")) * 1000 / ${step})::int idx,
        count(*) FILTER(WHERE ${health?Prisma.sql`true`:comparable})::int n,
        count(*) FILTER(WHERE ${comparable} AND ${learningGate("api",ids[0]??endpointId)})::int normal,
        bool_or(alerts <> '[]'::jsonb) abnormal FROM "ApiVisit" v
      WHERE "endpointId"=ANY(${ids}::text[]) ${visitFilter} AND "occurredAt" > ${new Date(+now - 31 * DAY)} AND "occurredAt" <= ${now} GROUP BY 1`,
    prisma.apiVisit.groupBy({ by: ["ip"], where: { ...where, ip: { not: null } }, _count: { ip: true }, orderBy: { _count: { ip: "desc" } }, take: 10 }),
    prisma.apiVisit.groupBy({ by: ["actor"], where: { ...where, actor: { not: null } }, _count: { actor: true }, orderBy: { _count: { actor: "desc" } }, take: 10 }),
    prisma.apiVisit.findMany({ where: { ...where, alerts: { not: [] } }, orderBy: { occurredAt: "desc" }, take: 20,
      select: { endpointId:true, occurredAt: true, alerts: true,ip:true,actor:true } }),
    prisma.riskFact.findMany({ where: { ...ELIGIBLE_FACT_WHERE, endpointId:{in:ids}, rule: { category: "behavior_anomaly" } },
      select: { id: true, endpointId:true, rule: { select: { code: true } } } }),
    health||!ids.length?null:windowReference(prisma, ids, now),
    prisma.apiEndpoint.aggregate({where:{id:{in:ids}},_min:{firstVisitAt:true},_max:{lastVisitAt:true}}),
    prisma.$queryRaw<{agentId:string;port:number;backendPorts:number[];requests:number;bytes:number;errors:number;anomalies:number}[]>`
      SELECT v."agentId",e."observedPort" port,count(*)::int requests,sum(v.bytes)::float8 bytes,
        coalesce(array_agg(DISTINCT v."backendPort" ORDER BY v."backendPort") FILTER(WHERE v."backendPort" IS NOT NULL),'{}') "backendPorts",
        count(*) FILTER(WHERE v."httpStatus">=500)::int errors,sum(jsonb_array_length(v.alerts))::int anomalies
      FROM "ApiVisit" v JOIN "ApiEndpoint" e ON v."endpointId"=e.id WHERE v."endpointId"=ANY(${ids}::text[]) ${visitFilter}
        AND v."occurredAt" > ${since} AND v."occurredAt" <= ${now} ${countedErrors(pairs)} GROUP BY 1,2 ORDER BY 3 DESC`,
    prisma.agentNode.findMany({select:{id:true,name:true}}),routeMap(prisma,endpoint.assetId),
  ]);
  const counts = new Map(buckets.map(b => [b.idx, b]));
  const trend = Array.from({ length: days * DAY / step }, (_, i) => {
    const time = +now - (i+1) * step;
    const previous = Array.from({ length: 30 }, (_, d) => counts.get(i + (d+1)*DAY/step)?.normal || 0);
    return { time, requests: counts.get(i)?.n || 0, abnormal: !!counts.get(i)?.abnormal, median: health?null:baseline(time, previous)?.median ?? null };
  }).reverse();
  return NextResponse.json({
    ...span._min,...span._max,...summary[0],trend,ref,mature:!!span._min.firstVisitAt && +now- +span._min.firstVisitAt>=7*DAY,
    nodes:breakdown.map(({agentId,port,...counts})=>({
      name:agents.find(a=>a.id===agentId)?.name ?? "历史节点",port,...counts,
      mappedPort:mapping?.nodes.find(n=>n.agentId===agentId)?.port,
    })),
    ips: await Promise.all(ips.map(async x => ({ name: x.ip, count: x._count.ip, location: await ipLocation(x.ip) }))),
    actors: actors.map(x => ({ name: x.actor, count: x._count.actor })),
    events: events.flatMap(e => (e.alerts as {code:string;reason:string}[]).map(a => ({
      time: e.occurredAt, ip:e.ip,actor:e.actor, reason: a.reason, code: a.code, factId: facts.find(f => f.endpointId===e.endpointId && f.rule.code === a.code)?.id,
    }))),
  });
}
