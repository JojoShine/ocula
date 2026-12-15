BEGIN;

ALTER TABLE "FactEvidence" ADD COLUMN "attackImpact" TEXT;

CREATE TABLE "AttackObservation" (
  "id" TEXT NOT NULL PRIMARY KEY,
  "assetId" TEXT NOT NULL REFERENCES "Asset"("id") ON DELETE CASCADE ON UPDATE CASCADE,
  "ruleCode" TEXT NOT NULL,
  "method" TEXT NOT NULL,
  "normalizedPath" TEXT NOT NULL,
  "observedPort" INTEGER NOT NULL,
  "sourceKind" TEXT NOT NULL,
  "sourceKey" TEXT NOT NULL DEFAULT '',
  "occurredAt" TIMESTAMP(3) NOT NULL,
  "httpStatus" INTEGER NOT NULL,
  "outcome" TEXT NOT NULL,
  "reason" TEXT NOT NULL,
  "coverage" TEXT NOT NULL,
  "blocked" BOOLEAN NOT NULL DEFAULT FALSE,
  "decisionVersion" INTEGER NOT NULL DEFAULT 1,
  "legacyEvidenceId" TEXT
);

CREATE UNIQUE INDEX "AttackObservation_legacyEvidenceId_key" ON "AttackObservation"("legacyEvidenceId");
CREATE INDEX "AttackObservation_occurredAt_idx" ON "AttackObservation"("occurredAt" DESC);
CREATE INDEX "AttackObservation_assetId_ruleCode_sourceKey_occurredAt_idx"
  ON "AttackObservation"("assetId", "ruleCode", "sourceKey", "occurredAt" DESC);

-- Legacy snippets lacking positive content evidence stay available in attack history.
WITH legacy AS (
  SELECT e."id", a."id" AS asset_id, r."code", p."method", p."normalizedPath",
         p."observedPort", e."occurredAt", e."httpStatus",
         CASE WHEN e."actorHash" LIKE 'act_%' THEN e."actorHash"
              WHEN nullif(e."sourceIp", '') IS NOT NULL THEN md5(e."sourceIp") ELSE '' END AS source_key,
         e."maskedResponseSnippet" AS snippet,
         (p."method" = 'GET' AND p."normalizedPath" ~* '/etc/passwd$'
           AND e."matchedPaths" = ARRAY['$.path']::text[]
           AND nullif(e."maskedRequestJson"->>'maskedQuery', '') IS NULL
           AND NOT (e."maskedRequestJson" ? 'bodyPreview')) AS direct_get
  FROM "FactEvidence" e
  JOIN "RiskFact" f ON f."id" = e."factId"
  JOIN "RiskRule" r ON r."id" = f."ruleId"
  JOIN "Asset" a ON a."id" = f."assetId"
  JOIN "ApiEndpoint" p ON p."id" = f."endpointId"
  WHERE r."code" = 'PATH_TRAVERSAL_OR_LFI' AND f."source" = 'passive_traffic'
    AND f."excludedAt" IS NULL AND e."excludedAt" IS NULL AND NOT a."inventoryExcluded"
    AND f."status" <> 'false_positive'
), classified AS (
  SELECT legacy.*, COALESCE(direct_get AND proof.valid, FALSE) AS disclosed
  FROM legacy
  CROSS JOIN LATERAL (
    SELECT count(*) >= 2 AND count(*) FILTER (WHERE line LIKE 'root:x:0:0:%') = 1
      AND count(*) FILTER (WHERE line NOT LIKE 'root:%') >= 1
      AND bool_and(line ~ '^[a-z_][a-z0-9_.-]*:[x*!]:[0-9]+:[0-9]+:[^:<>]*:/[^:[:space:]<>]*:/[^:[:space:]<>]+$') AS valid
    FROM regexp_split_to_table(btrim(snippet, E' \r\n\t'), E'\r?\n') AS lines(line)
  ) proof
)
INSERT INTO "AttackObservation" (
  "id", "assetId", "ruleCode", "method", "normalizedPath", "observedPort", "sourceKind",
  "sourceKey", "occurredAt", "httpStatus", "outcome", "reason", "coverage", "legacyEvidenceId"
)
SELECT 'legacy:' || "id", asset_id, code, method, "normalizedPath", "observedPort", 'history',
       source_key, "occurredAt", "httpStatus",
       CASE WHEN disclosed THEN 'impact' ELSE 'attempt' END,
       CASE WHEN disclosed THEN 'file_disclosed' ELSE 'legacy_evidence_insufficient' END,
       CASE WHEN nullif(snippet, '') IS NULL THEN 'missing' ELSE 'historical_snippet' END,
       "id"
FROM classified
ON CONFLICT ("legacyEvidenceId") DO NOTHING;

UPDATE "FactEvidence" e SET "attackImpact" = o."reason"
FROM "AttackObservation" o
WHERE o."legacyEvidenceId" = e."id" AND o."outcome" = 'impact';

WITH history_counts AS (
  SELECT f."id", count(*) FILTER (WHERE e."attackImpact" IS NOT NULL)::int AS impacts,
         min(e."occurredAt") FILTER (WHERE e."attackImpact" IS NOT NULL) AS first_impact,
         max(e."occurredAt") FILTER (WHERE e."attackImpact" IS NOT NULL) AS last_impact
  FROM "RiskFact" f
  JOIN "RiskRule" r ON r."id" = f."ruleId"
  LEFT JOIN "FactEvidence" e ON e."factId" = f."id" AND e."excludedAt" IS NULL
  WHERE r."code" = 'PATH_TRAVERSAL_OR_LFI' AND f."source" = 'passive_traffic'
    AND f."excludedAt" IS NULL AND f."status" <> 'false_positive'
  GROUP BY f."id"
)
UPDATE "RiskFact" f
SET "occurrenceCount" = hc.impacts, "maxAffectedRecords" = LEAST(hc.impacts, 1),
    "firstSeenAt" = COALESCE(hc.first_impact, f."firstSeenAt"),
    "lastSeenAt" = COALESCE(hc.last_impact, f."lastSeenAt")
FROM history_counts hc WHERE hc."id" = f."id";

COMMIT;
