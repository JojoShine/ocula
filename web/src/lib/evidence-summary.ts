import { inferPhones, type HistoricalCounts, type PhoneStats } from "./bulk-evidence";
import { Prisma } from "@prisma/client";
import prisma from "./prisma";

// Extract only the flags used by list badges and field review. Packet bodies stay in PostgreSQL.
export async function evidenceSummaries(ids: string[]) {
  if (!ids.length) return new Map<string, Summary>();
  const rows = await prisma.$queryRaw<Summary[]>`
    SELECT id, coalesce("maskedResponseSnippet" <> '', false) AS "hasSummary",
      jsonb_strip_nulls(jsonb_build_object(
        'riskReview', m->'riskReview', 'authClue', m->'authClue', 'plaintextHttp', m->'plaintextHttp',
        'fieldRefs', m->'fieldRefs', 'phoneStats', m->'phoneStats', 'passwordCheck', m->'passwordCheck',
        'behavior', CASE WHEN m ? 'behavior' THEN jsonb_build_object('reason', m#>'{behavior,reason}') END,
        'details', jsonb_build_object('missingHeaders', m#>'{details,missingHeaders}', 'versionLeaks', m#>'{details,versionLeaks}'),
        'externalAlert', CASE WHEN m ? 'externalAlert' THEN true END,
        'businessSnapshot', m->'businessSnapshot', 'packetSnapshot', m->'packetSnapshot',
        'snapshotExpiresAt', m->'snapshotExpiresAt', 'businessPendingUntil', m->'businessPendingUntil'
      )) AS meta
    FROM (SELECT id, "maskedRequestJson" AS m, "maskedResponseSnippet" FROM "FactEvidence"
          WHERE id IN (${Prisma.join(ids)})) e`;
  return new Map(rows.map(row => [row.id, row]));
}

type Summary = { id: string; meta: Prisma.JsonObject; hasSummary: boolean };

// Only correlate evidence from the same exchange. A matching URL or actor is insufficient.
export async function historicalPhones(ids:string[]) {
  const result = new Map<string,PhoneStats>();
  if (!ids.length) return result;
  const rows = await prisma.$queryRaw<(HistoricalCounts & {id:string})[]>`
    SELECT e.id, v.sensitive AS total, cardinality(v.hashes) AS digests,
      b."matchedCount" AS bulk, b."maskedRequestJson"->'fieldRefs' AS refs,
      k."matchedCount" AS other, k."matchedPaths"[1] AS "otherPath"
    FROM "FactEvidence" e
    JOIN "ApiVisit" v ON v.id=e."visitId" AND v."agentId"=e."agentId" AND v."occurredAt"=e."occurredAt"
    JOIN "FactEvidence" b ON b."visitId"=v.id AND b."agentId"=v."agentId" AND b."occurredAt"=v."occurredAt"
    JOIN "RiskFact" bf ON bf.id=b."factId" AND bf."endpointId"=v."endpointId"
    JOIN "RiskRule" br ON br.id=bf."ruleId" AND br.code='BULK_SENSITIVE_EXPORT'
    JOIN "FactEvidence" k ON k."visitId"=v.id AND k."agentId"=v."agentId" AND k."occurredAt"=v."occurredAt"
    JOIN "RiskFact" kf ON kf.id=k."factId" AND kf."endpointId"=v."endpointId"
    JOIN "RiskRule" kr ON kr.id=kf."ruleId" AND kr.code='SECRET_KEY_RESPONSE_LEAK'
    WHERE e.id IN (${Prisma.join(ids)}) AND v.incomplete AND v."httpStatus" BETWEEN 200 AND 299
      AND b."excludedAt" IS NULL AND bf."excludedAt" IS NULL AND bf.status<>'false_positive'
      -- A dismissed access-ID alert only subtracts its original non-phone hits.
      AND k."excludedAt" IS NULL AND (kf."excludedAt" IS NULL OR kf.status='false_positive')
      AND k."matchedDataTypes"=ARRAY['aliyun_ak']::text[] AND cardinality(k."matchedPaths")=1
      AND cardinality(v."sensitiveTypes")=2 AND v."sensitiveTypes" @> ARRAY['cn_phone','aliyun_ak']::text[]
      AND b."matchedPaths"=e."matchedPaths" AND b."matchedDataTypes"=e."matchedDataTypes"`;
  const seen = new Set<string>();
  for (const row of rows) {
    if (seen.has(row.id)) { result.delete(row.id); continue; }
    seen.add(row.id);
    const stats = inferPhones(row);
    if (stats) result.set(row.id,stats);
  }
  return result;
}
