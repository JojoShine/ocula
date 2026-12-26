import {healthPath} from "./endpoint-kind";
import { Prisma } from "@prisma/client";
import { pathReason,prefixedHealth } from "./visit-quality";

export const healthEndpointSql=Prisma.sql`(e.method IN ('GET','HEAD') AND e."normalizedPath" ~* ${healthPath.source})`;

// Use the persisted label for shared pages and cover historic unclassified or failed probes.
export const healthVisit=Prisma.sql`(v."trafficClass"='health' OR v."endpointId" IN (
  SELECT e.id FROM "ApiEndpoint" e WHERE ${healthEndpointSql}
))`;
export const businessVisit=Prisma.sql`NOT ${healthVisit}`;

// Checks are recorded at completion. Access logs may truncate the request timestamp to seconds.
// Correlate after collection so a check arriving after its visit can still be matched.
export async function classifyHealthChecks(db:Prisma.TransactionClient,from:Date,to:Date){
  const taskReason="与 Ocula 可用性检查的目标、时间及响应状态唯一匹配";
  return db.$queryRaw<{changed:number;matched:number;queued:number}[]>`
    WITH candidates AS MATERIALIZED (
      SELECT v.id,v."agentId",v."occurredAt",v."httpStatus",e.method,e."normalizedPath",e."observedPort",a.host,
        e."normalizedPath" ~* ${prefixedHealth.source} AS probe
      FROM "ApiVisit" v JOIN "ApiEndpoint" e ON e.id=v."endpointId" JOIN "Asset" a ON a.id=e."assetId"
      WHERE v."occurredAt">=${new Date(+from-2000)} AND v."occurredAt"<${to} AND e.method IN ('GET','HEAD')
        AND v."trafficClass" IN ('unknown','health') AND v."classReason"<>'' AND v."clientType" IN ('absent','other')
        AND v."identitySeen" IS NOT TRUE AND v."uaSeen" IS NOT TRUE AND v."httpStatus" BETWEEN 200 AND 399
        AND v."learningIssue"='clear' AND NOT v.incomplete AND NOT v.download AND NOT v.resumed
        AND v.sensitive=0 AND v.alerts='[]'::jsonb AND NOT a."inventoryExcluded"
        AND NOT EXISTS (SELECT FROM "TrafficOverride" o WHERE o."agentId"=v."agentId"
          AND o."endpointId"=v."endpointId" AND o."clientType"=v."clientType")
    ), pairs AS (
      SELECT v.id,count(*) OVER (PARTITION BY c.id) visits,count(*) OVER (PARTITION BY v.id) checks
      FROM candidates v JOIN "ServiceMonitor" m ON m.host=v.host AND v.method='GET' AND m.kind IN ('http','https')
        AND rtrim(m.path,'/')=rtrim(v."normalizedPath",'/')
        AND (v."observedPort"=m.port OR v."observedPort"=0 AND m.port=CASE m.kind WHEN 'https' THEN 443 ELSE 80 END)
      JOIN LATERAL (SELECT id FROM "ServiceCheck" c WHERE c."monitorId"=m.id AND c.ok
        AND c.at BETWEEN v."occurredAt"-interval '250 milliseconds' AND v."occurredAt"+interval '1500 milliseconds'
        AND c.metrics->>'status'=v."httpStatus"::text LIMIT 2) c ON true
    ), targets AS (
      SELECT v.id,p.id IS NOT NULL AS matched FROM candidates v
      LEFT JOIN pairs p ON p.id=v.id AND p.visits=1 AND p.checks=1 WHERE v."occurredAt">=${from} AND (v.probe OR p.id IS NOT NULL)
    ), changed AS (
      UPDATE "ApiVisit" v SET "trafficClass"='health',predicted='health',learnable=false,
        "classConfidence"=CASE WHEN t.matched THEN 'high' ELSE 'medium' END,
        "classReason"=CASE WHEN t.matched THEN ${taskReason} ELSE ${pathReason} END
      FROM targets t WHERE v.id=t.id AND (v."trafficClass"='unknown'
        OR v."trafficClass"='health' AND t.matched AND v."classReason"<>${taskReason})
      RETURNING v."agentId",v."occurredAt",t.matched
    ), queued AS (
      INSERT INTO "BaselineRecheck" ("agentId",at,scope)
      SELECT DISTINCT "agentId",date_bin('5 minutes',"occurredAt",timestamp '2000-01-01'),'api'
      FROM changed WHERE "occurredAt">=(SELECT min(at) FROM "BaselineSample")
        AND "occurredAt"<(SELECT max(at)+interval '5 minutes' FROM "BaselineSample")
      ON CONFLICT DO NOTHING RETURNING 1
    ) SELECT count(*)::int changed,count(*) FILTER(WHERE matched)::int matched,(SELECT count(*)::int FROM queued) queued FROM changed`;
}
