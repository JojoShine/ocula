import type { Prisma } from "@prisma/client";
import { windowMs, windowCount, type VisitBucket } from "./business-health";

export function businessEndpoints(db:Prisma.TransactionClient) {
  return db.$queryRaw<{id:string;host:string;method:string;normalizedPath:string;observedPort:number;businessId:string|null;hitCount:number}[]>`
      SELECT e.id,a.host,e.method,e."normalizedPath",e."observedPort",e."businessId",e."hitCount"
      FROM "ApiEndpoint" e JOIN "Asset" a ON e."assetId"=a.id WHERE NOT a."inventoryExcluded" AND e."resourceKind"='api'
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
