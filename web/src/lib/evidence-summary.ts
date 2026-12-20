import { Prisma } from "@prisma/client";
import prisma from "./prisma";

// Extract only the flags used by list badges and field review. Packet bodies stay in PostgreSQL.
export async function evidenceSummaries(ids: string[]) {
  if (!ids.length) return new Map<string, Summary>();
  const rows = await prisma.$queryRaw<Summary[]>`
    SELECT id, coalesce("maskedResponseSnippet" <> '', false) AS "hasSummary",
      jsonb_strip_nulls(jsonb_build_object(
        'riskReview', m->'riskReview', 'authClue', m->'authClue', 'plaintextHttp', m->'plaintextHttp',
        'fieldRefs', m->'fieldRefs', 'passwordCheck', m->'passwordCheck',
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
