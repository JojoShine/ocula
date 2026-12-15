BEGIN;

ALTER TABLE "FactEvidence" ADD COLUMN "excludedAt" TIMESTAMP(3);

-- These evidence IDs were reviewed on the live instance. The same _cb value
-- appeared in the query and the same-host Origin. Preserve the audit records
-- and keep the endpoint and rule eligible for future independent findings.
UPDATE "FactEvidence" ev
SET "excludedAt" = NOW()
FROM "RiskFact" f, "RiskRule" r, "ApiEndpoint" e, "Asset" a
WHERE ev."factId" = f.id
  AND f."ruleId" = r.id
  AND f."endpointId" = e.id
  AND f."assetId" = a.id
  AND a.host = 'tbtparent.me'
  AND e.method = 'POST'
  AND e."normalizedPath" = '/'
  AND ev."httpStatus" = 404
  AND ev."matchedDataTypes" = ARRAY['bank_card']::text[]
  AND (
    (ev.id = 'cmxfptk4i0iz4p83lmht8doca' AND r.code = 'QUERY_SENSITIVE_LEAK'
      AND ev."matchedPaths" = ARRAY['$.query._cb']::text[])
    OR
    (ev.id = 'cmxfptk520izcp83lkqy0np9y' AND r.code = 'SHADOW_API_SENSITIVE_FLOW'
      AND ev."matchedPaths" @> ARRAY['$.query._cb', '$.header.origin']::text[]
      AND cardinality(ev."matchedPaths") = 2)
  );

UPDATE "RiskFact" f
SET "occurrenceCount" = 0, "maxAffectedRecords" = 0
WHERE f.id IN ('cmxfptk4f0iz2p83lj9ro0d5l', 'cmxfptk500izap83l07t1lcdt')
  AND f.status = 'open'
  AND f."occurrenceCount" = 1
  AND EXISTS (
    SELECT 1 FROM "FactEvidence" ev WHERE ev."factId" = f.id AND ev."excludedAt" IS NOT NULL
  )
  AND NOT EXISTS (
    SELECT 1 FROM "FactEvidence" ev WHERE ev."factId" = f.id AND ev."excludedAt" IS NULL
  );

COMMIT;
