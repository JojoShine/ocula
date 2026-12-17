import { Prisma } from "@prisma/client";
import { windowMs, windowCount, type VisitBucket } from "./business-health";

export function businessEndpoints(db:Prisma.TransactionClient, sourcesAt?:number) {
  // Only the business inventory needs source attribution. Keep scheduler queries lightweight.
  const sources = sourcesAt === undefined ? Prisma.empty : Prisma.sql`,
        v.agents AS observed,
        CASE WHEN i.scope=-1 THEN ARRAY(SELECT n->>'agentId' FROM jsonb_array_elements(m.nodes) n) END AS routed`;
  const joins = sourcesAt === undefined ? Prisma.empty : Prisma.sql`
      LEFT JOIN "ApiRouteMap" m ON m."assetId"=e."assetId"
      LEFT JOIN (
        SELECT "endpointId", array_agg(DISTINCT "agentId") AS agents FROM "ApiVisit"
        WHERE "occurredAt" > ${new Date(sourcesAt-86400000)} AND "occurredAt" <= ${new Date(sourcesAt)}
        GROUP BY "endpointId"
      ) v ON v."endpointId"=e.id`;
  return db.$queryRaw<{id:string;logicalId:string;routeScope:number;host:string;method:string;normalizedPath:string;observedPort:number;businessId:string|null;hitCount:number;observed?:string[]|null;routed?:string[]|null}[]>`
      SELECT e.id,i."logicalId",i.scope AS "routeScope",a.host,e.method,e."normalizedPath",e."observedPort",e."businessId",e."hitCount"${sources}
      FROM "ApiEndpoint" e JOIN "ApiIdentity" i ON i.id=e.id JOIN "Asset" a ON e."assetId"=a.id ${joins}
      WHERE NOT a."inventoryExcluded" AND e."resourceKind"='api'
      ORDER BY e."lastSeenAt" DESC,e.id`;
}

export function visitBuckets(db:Prisma.TransactionClient,at:number,count=windowCount) {
  return db.$queryRaw<VisitBucket[]>`
      SELECT "endpointId", floor(extract(epoch FROM (${new Date(at)}::timestamp - "occurredAt")) / ${windowMs/1000})::int AS "index",
        count(*)::int AS requests, count("httpStatus")::int AS known,
        count(*) FILTER (WHERE "httpStatus" BETWEEN 500 AND 599)::int AS failures
      FROM "ApiVisit" WHERE "occurredAt" > ${new Date(at-windowMs*count)} AND "occurredAt" <= ${new Date(at)}
      GROUP BY 1,2`;
}
