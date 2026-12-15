import { Prisma } from "@prisma/client";
import { NextResponse } from "next/server";
import { z } from "zod";
import { jsonError, requireAdminSession } from "@/lib/api-auth";
import { parsePaginationParams } from "@/lib/pagination";
import prisma from "@/lib/prisma";

interface Group {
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
  ruleCode: z.literal("PATH_TRAVERSAL_OR_LFI"),
  observedPort: z.coerce.number().int().min(0).max(65535),
  sourceKey: z.string().max(128),
  bucket: z.string().datetime(),
});

const WINDOW_MS = 5 * 60 * 1000;

export async function GET(req: Request) {
  const auth = requireAdminSession(req);
  if (!auth.ok) return auth.response;

  const { searchParams } = new URL(req.url);
  const { page, skip, take } = parsePaginationParams(searchParams, { defaultPageSize: 20, maxPageSize: 100 });
  if (searchParams.has("bucket")) {
    const group = groupSchema.safeParse(Object.fromEntries(searchParams));
    if (!group.success) return jsonError("Invalid attack event group", 400);
    const { bucket, ...key } = group.data;
    const start = new Date(bucket);
    if (start.getTime() % WINDOW_MS !== 0) return jsonError("Invalid attack event window", 400);
    const items = await prisma.attackObservation.findMany({
      where: {
        ...key, asset: { inventoryExcluded: false },
        occurredAt: { gte: start, lt: new Date(start.getTime() + WINDOW_MS) },
      },
      select: {
        id: true, occurredAt: true, method: true, normalizedPath: true, httpStatus: true,
        outcome: true, blocked: true, reason: true, coverage: true, decisionVersion: true, sourceKind: true,
      },
      orderBy: [{ occurredAt: "desc" }, { id: "asc" }], skip, take: take + 1,
    });
    return NextResponse.json({ items: items.slice(0, take), page, hasNextPage: items.length > take });
  }

  const now = Date.now();
  const from = searchParams.get("from") ?? new Date(now - 7 * 86_400_000).toISOString();
  const to = searchParams.get("to") ?? new Date(now).toISOString();
  const bounds = z.tuple([z.string().datetime(), z.string().datetime()]).safeParse([from, to]);
  if (!bounds.success || Date.parse(from) >= Date.parse(to) || Date.parse(to) - Date.parse(from) > 7 * 86_400_000) {
    return jsonError("Invalid attack event time range", 400);
  }
  const host = searchParams.get("host")?.trim().slice(0, 255);
  const start = new Date(Math.floor(Date.parse(from) / WINDOW_MS) * WINDOW_MS);
  const end = new Date(Math.ceil(Date.parse(to) / WINDOW_MS) * WINDOW_MS);
  const groups = await prisma.$queryRaw<(Group & {total:number})[]>`
    SELECT o."assetId", a."host", o."ruleCode", o."observedPort", o."sourceKey",
           date_bin('5 min', o."occurredAt", TIMESTAMP '2000-01-01') AS bucket,
           count(*) OVER()::int AS total, count(*)::int AS requests, count(DISTINCT o."normalizedPath")::int AS paths,
           count(*) FILTER (WHERE o."outcome" = 'attempt')::int AS attempts,
           count(*) FILTER (WHERE o."outcome" = 'blocked')::int AS blocked,
           count(*) FILTER (WHERE o."outcome" = 'impact')::int AS impacts
    FROM "AttackObservation" o JOIN "Asset" a ON a."id" = o."assetId"
    WHERE a."inventoryExcluded" = FALSE AND o."occurredAt" >= ${start} AND o."occurredAt" < ${end}
      ${host ? Prisma.sql`AND a."host" = ${host}` : Prisma.empty}
    GROUP BY 1, 2, 3, 4, 5, 6
    ORDER BY bucket DESC, o."assetId", o."ruleCode", o."observedPort", o."sourceKey"
    LIMIT ${take} OFFSET ${skip}`;
  const total = groups[0]?.total ?? 0;
  return NextResponse.json({ items: groups.map(({total: _, ...group}) => group), page, total, hasNextPage: skip + take < total });
}
