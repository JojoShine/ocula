import {webSource} from "@/lib/review-sources";
import {attackOrigin} from "@/lib/attack-origin";
import { Prisma } from "@prisma/client";
import { NextResponse } from "next/server";
import { z } from "zod";
import { jsonError, requireReadSession } from "@/lib/api-auth";
import { parsePaginationParams } from "@/lib/pagination";
import prisma from "@/lib/prisma";

import {ipProfile} from "@/lib/ip-location";
import {detail} from "./detail";

interface Group {
  direct:boolean;
  sourceIp:string|null;
  sourceBasis:string;
  assetId: string;
  host: string;
  ruleCode: string;
  observedPort: number;
  sourceKey: string;
  bucket: Date;
  requests: number;
  paths: number;
  attempts: number;
  blocked: number;
  impacts: number;
}

const groupSchema = z.object({
  assetId: z.string().min(1).max(100),
  ruleCode: z.enum(["PATH_TRAVERSAL_OR_LFI", "CMD_INJECTION_OR_SSRF","SQLI_ATTACK_DETECTED","XSS_ATTACK_DETECTED","WEAK_PASSWORD_LOGIN"]),
  observedPort: z.coerce.number().int().min(0).max(65535),
  sourceKey: z.string().max(128),
  sourceIp: z.string().max(64).optional(),
  from: z.string().datetime().optional(),
  to: z.string().datetime().optional(),
  bucket: z.string().datetime(),
});

const WINDOW_MS = 5 * 60 * 1000;

export async function GET(req: Request) {
  const auth = await requireReadSession(req);
  if (!auth.ok) return auth.response;

  const { searchParams } = new URL(req.url);
  const origin=searchParams.get("origin")??"primary";
  if (!["primary","local","all"].includes(origin)) return jsonError("来源范围无效",400);
  const originFilter=attackOrigin(origin);
  const outcome=searchParams.get("outcome");
  if (outcome!==null && !["attempt","blocked","impact"].includes(outcome)) return jsonError("判定结果无效",400);
  const id=searchParams.get("id");
  if (id) return id.length>128 ? jsonError("无效记录",400) : detail(id);
  const { page, skip, take } = parsePaginationParams(searchParams, { defaultPageSize: 20, maxPageSize: 100 });
  if (searchParams.has("bucket")) {
    const group = groupSchema.safeParse(Object.fromEntries(searchParams));
    if (!group.success) return jsonError("Invalid attack event group", 400);
    const { bucket, from, to, sourceIp, ...key } = group.data;
    const start = new Date(bucket);
    if (start.getTime() % WINDOW_MS !== 0) return jsonError("Invalid attack event window", 400);
    const items = await prisma.$queryRaw<unknown[]>`
      SELECT o.id,o."occurredAt",o.method,o."normalizedPath",o."httpStatus",o.outcome,o.blocked,
        o.reason,o.coverage,o."decisionVersion",o."sourceKind"
      FROM "AttackObservation" o JOIN "Asset" a ON a.id=o."assetId"
      WHERE NOT a."inventoryExcluded" ${originFilter} AND o."assetId"=${key.assetId} AND o."ruleCode"=${key.ruleCode}
        AND o."sourceKey"=${key.sourceKey} AND o."observedPort"=${key.observedPort}
        ${sourceIp===undefined ? Prisma.empty : Prisma.sql`AND o."sourceIp" IS NOT DISTINCT FROM ${sourceIp||null}`}
        ${outcome ? Prisma.sql`AND o.outcome=${outcome}` : Prisma.empty}
        AND o."occurredAt">=${new Date(Math.max(+start, from ? Date.parse(from) : +start))}
        AND o."occurredAt"<${new Date(Math.min(+start+WINDOW_MS, to ? Date.parse(to) : +start+WINDOW_MS))}
      ORDER BY o."occurredAt" DESC,o.id ASC LIMIT ${take+1} OFFSET ${skip}`;
    return NextResponse.json({ items: items.slice(0, take), page, hasNextPage: items.length > take });
  }

  const now = Date.now();
  const from = searchParams.get("from") ?? new Date(now - 7 * 86_400_000).toISOString();
  const to = searchParams.get("to") ?? new Date(now).toISOString();
  const bounds = z.tuple([z.string().datetime(), z.string().datetime()]).safeParse([from, to]);
  if (!bounds.success || Date.parse(from) >= Date.parse(to) || Date.parse(to) - Date.parse(from) > 30 * 86_400_000) {
    return jsonError("Invalid attack event time range", 400);
  }
  const host = searchParams.get("host")?.trim().slice(0, 255);
  const start = new Date(from);
  const end = new Date(to);
  const source=searchParams.get("source");
  const target=searchParams.get("target");
  const view=searchParams.get("view")??"records";
  if ((source?.length??0)>128 || (target?.length??0)>150 || !["records","sources","targets","trend"].includes(view)) {
    return jsonError("筛选条件无效",400);
  }
  const sourceId=Prisma.sql`COALESCE(o."sourceIp", NULLIF(o."sourceKey",''), 'unknown')`;
  const targetId=Prisma.sql`o."assetId" || ':' || o."observedPort"::text`;
  const scope=Prisma.sql`
    FROM "AttackObservation" o JOIN "Asset" a ON a.id=o."assetId"
    WHERE NOT a."inventoryExcluded" ${originFilter} AND o."occurredAt" >= ${start} AND o."occurredAt" < ${end}
    ${outcome ? Prisma.sql`AND o.outcome=${outcome}` : Prisma.empty}
    ${host ? Prisma.sql`AND a.host=${host}` : Prisma.empty}
    ${source ? Prisma.sql`AND ${sourceId}=${source}` : Prisma.empty}
    ${target ? Prisma.sql`AND ${targetId}=${target}` : Prisma.empty}`;
  if (view==="trend") {
    const hourly=+end-+start<=25*3600000;
    const rows=await prisma.$queryRaw`
      SELECT date_bin(${hourly?"1 hour":"1 day"}::interval,o."occurredAt",${start}::timestamp) AS at,
       count(*)::int AS requests ${scope} GROUP BY 1 ORDER BY 1`;
    return NextResponse.json({items:rows,start,end,step:hourly?3600000:86400000});
  }
  const counts=Prisma.sql`
    count(*) OVER()::int AS total, count(*)::int AS requests, count(DISTINCT o."normalizedPath")::int AS paths,
    count(*) FILTER (WHERE o.outcome='attempt')::int AS attempts,
    count(*) FILTER (WHERE o.outcome='blocked')::int AS blocked,
    count(*) FILTER (WHERE o.outcome='impact')::int AS impacts`;
  if (view!=="records") {
    const sources=view==="sources";
    const key=sources ? sourceId : targetId;
    const rows=await prisma.$queryRaw<{key:string;sourceIp:string|null;total:number}[]>`
      SELECT ${key} AS key,
        ${sources ? Prisma.sql`min(o."sourceIp") AS "sourceIp",string_agg(DISTINCT o."sourceBasis",',') AS "sourceBasis"`
          : Prisma.sql`min(a.host) AS host,min(o."observedPort") AS "observedPort"`},
        count(DISTINCT ${sources?targetId:sourceId})::int AS peers,
        count(DISTINCT NULLIF(o.trace->>'userAgent',''))::int AS clients,
        min(o."occurredAt") AS first,max(o."occurredAt") AS last,
        ${counts} ${scope} GROUP BY 1 ORDER BY impacts DESC,requests DESC, max(o."occurredAt") DESC,1
        LIMIT ${take} OFFSET ${skip}`;
    const items=await Promise.all(rows.map(async ({total:_,...row})=>({
      ...row,...(row.sourceIp?await ipProfile(row.sourceIp):{}),
    })));
    return NextResponse.json({items,total:rows[0]?.total??0,page});
  }
  const groups = await prisma.$queryRaw<(Group & {total:number})[]>`
    SELECT o."assetId", a."host", o."ruleCode", o."observedPort", o."sourceKey",
           date_bin('5 min', o."occurredAt", TIMESTAMP '2000-01-01') AS bucket,
           o."sourceIp",string_agg(DISTINCT o."sourceBasis",',') AS "sourceBasis",
           bool_and(coalesce(o."sourceBasis"='peer' AND o.trace->>'peerIp'=o."sourceIp" AND o.trace->>'invalid'='false'
             AND o.trace->'forwarded'='[]'::jsonb AND o.trace->>'realIp' IS NULL,false)) AS direct,
           bool_and(o.reason='image_url_denied') AS "imageDenied",
           ${counts} ${scope}
    GROUP BY 1, 2, 3, 4, 5, 6, 7
    ORDER BY bucket DESC, o."assetId", o."ruleCode", o."observedPort", o."sourceKey", o."sourceIp"
    LIMIT ${take} OFFSET ${skip}`;
  const total = groups[0]?.total ?? 0;
  const items=await Promise.all(groups.map(async ({total:_,...group})=>({
    ...group,webSource:webSource(group.host,group.sourceIp,group.sourceBasis,group.direct),...(group.sourceIp?await ipProfile(group.sourceIp):{}),
  })));
  return NextResponse.json({items, page, total, hasNextPage: skip + take < total});
}
