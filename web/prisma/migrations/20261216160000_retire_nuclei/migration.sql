BEGIN;

ALTER TABLE "ScanSchedule" ALTER COLUMN "profiles"
  SET DEFAULT ARRAY['exposures','headers_cors','tls','api_reverify']::text[];

-- An empty list would otherwise fall back to all checks. Pause single-profile schedules.
UPDATE "ScanSchedule"
SET "profiles" = array_remove("profiles", 'nuclei_cve'),
    "enabled" = CASE WHEN cardinality(array_remove("profiles", 'nuclei_cve')) = 0 THEN false ELSE "enabled" END,
    "nextRunAt" = CASE WHEN cardinality(array_remove("profiles", 'nuclei_cve')) = 0 THEN NULL ELSE "nextRunAt" END,
    "updatedAt" = CURRENT_TIMESTAMP
WHERE 'nuclei_cve' = ANY("profiles");

-- Reuse the archive marker to retain any historical facts and their evidence.
UPDATE "RiskRule" SET "enabled" = false, "category" = 'external_retired', "updatedAt" = CURRENT_TIMESTAMP
WHERE "code" = 'ACTIVE_NUCLEI_CVE_MATCH' AND "isBuiltin" AND "sourceId" IS NULL;

COMMIT;
