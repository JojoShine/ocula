BEGIN;

-- The captured response was reviewed. Both alerts matched the same policy enum.
UPDATE "FactEvidence" ev
SET "excludedAt" = now()
FROM "RiskFact" fact, "RiskRule" rule, "ApiEndpoint" endpoint, "Asset" asset
WHERE ev."factId" = fact.id AND fact."ruleId" = rule.id
  AND fact."endpointId" = endpoint.id AND fact."assetId" = asset.id
  AND asset.host = 'tbtparent.me' AND endpoint.method = 'PUT'
  AND endpoint."normalizedPath" = '/api/system/system-config' AND endpoint."observedPort" = 0
  AND fact.source = 'passive_traffic' AND ev."excludedAt" IS NULL
  AND ev."httpStatus" = 200 AND ev."authType" = 'bearer'
  AND ev."matchedPaths" = ARRAY['$.data.password_policy']::text[]
  AND ev."matchedDataTypes" = ARRAY['password']::text[] AND ev."matchedCount" = 1
  AND (
    (ev.id = 'cmxgbn8v006kpo93kpo24x9gp' AND rule.code = 'SECRET_KEY_RESPONSE_LEAK') OR
    (ev.id = 'cmxgbn8vi06kxo93k66xh5k8h' AND rule.code = 'SHADOW_API_SENSITIVE_FLOW')
  );

-- Leave these facts eligible for a future independent, genuine finding.
UPDATE "RiskFact" fact SET "occurrenceCount" = 0, "maxAffectedRecords" = 0
WHERE fact.id IN ('cmxgbn8uw06kno93kui553gza', 'cmxgbn8vg06kvo93khim0bnvj')
  AND fact.status = 'open' AND fact."occurrenceCount" = 1
  AND EXISTS (
    SELECT 1 FROM "FactEvidence" ev WHERE ev."factId" = fact.id AND ev."excludedAt" IS NOT NULL
      AND ev.id IN ('cmxgbn8v006kpo93kpo24x9gp', 'cmxgbn8vi06kxo93k66xh5k8h')
  )
  AND NOT EXISTS (SELECT 1 FROM "FactEvidence" ev WHERE ev."factId" = fact.id AND ev."excludedAt" IS NULL);

-- Remove only the derived field entry written by that request. Preserve its evidence above.
WITH removed AS (
  DELETE FROM "SensitiveField" field
  USING "ApiEndpoint" endpoint, "Asset" asset
  WHERE field.id = 'cmxgbn8uo06kko93klnpia7kl'
    AND field."endpointId" = endpoint.id AND endpoint."assetId" = asset.id
    AND asset.host = 'tbtparent.me' AND endpoint.method = 'PUT'
    AND endpoint."normalizedPath" = '/api/system/system-config' AND endpoint."observedPort" = 0
    AND field.direction = 'response_body' AND field."jsonPath" = '$.data.password_policy'
    AND field."dataType" = 'password' AND field."hitCount" = 1
    AND EXISTS (
      SELECT 1 FROM "FactEvidence" ev WHERE ev.id = 'cmxgbn8v006kpo93kpo24x9gp'
        AND ev."excludedAt" IS NOT NULL AND ev."occurredAt" = field."lastSeenAt"
    )
  RETURNING field.id
)
DELETE FROM "GraphEdge" edge USING removed
WHERE (edge."toType" = 'sensitive_field' AND edge."toId" = removed.id)
   OR (edge."fromType" = 'sensitive_field' AND edge."fromId" = removed.id);

COMMIT;
