BEGIN ISOLATION LEVEL REPEATABLE READ;

-- Only the reviewed GET endpoints and their three original shadow-flow snapshots.
CREATE TEMP TABLE reviewed_shadow_facts ON COMMIT DROP AS
SELECT f.id, f."endpointId", max(ev."occurredAt") AS last_hit
FROM "RiskFact" f
JOIN "RiskRule" r ON r.id = f."ruleId"
JOIN "Asset" a ON a.id = f."assetId"
JOIN "ApiEndpoint" ep ON ep.id = f."endpointId" AND ep."assetId" = a.id
JOIN "FactEvidence" ev ON ev."factId" = f.id AND ev."excludedAt" IS NULL
WHERE r.code = 'SHADOW_API_SENSITIVE_FLOW' AND f.source = 'passive_traffic'
  AND f.status = 'open' AND f."excludedAt" IS NULL
  AND ep.method = 'GET' AND ep."observedPort" = 0
  AND f.id IN ('cmxn1d5x528mqmu3kcii2ouy9', 'cmxmvuzao22zxmu3kswwmqhng')
GROUP BY f.id
HAVING count(*) = f."occurrenceCount" AND bool_and(
  ev."httpStatus" = 200 AND ev."matchedDataTypes" = ARRAY['cn_phone']::text[] AND (
    (a.host = 'tbtparent.me' AND ep."normalizedPath" = '/projects/{id}'
     AND ev.id = 'cmxn1d5x828msmu3kj0rcp9hs' AND ev."matchedCount" = 1
     AND ev."matchedPaths" = ARRAY['$.header.x-request-id']::text[])
    OR
    (a.host = 'www.counttech.cloud' AND ep."normalizedPath" = '/api/admins'
     AND ev.id IN ('cmxmvuzar22zzmu3kar9acxnw', 'cmxmvuzbn2308mu3kbm5pe4gn')
     AND ev."authType" = 'bearer' AND ev."matchedCount" = 3
     AND ev."matchedPaths" = ARRAY['$.data.items[*].phone_number']::text[])
  )
);

UPDATE "ApiEndpoint" SET "isShadow" = false
WHERE id IN (SELECT "endpointId" FROM reviewed_shadow_facts);

UPDATE "FactEvidence" SET "excludedAt" = now()
WHERE "factId" IN (SELECT id FROM reviewed_shadow_facts) AND "excludedAt" IS NULL;

UPDATE "RiskFact" SET "occurrenceCount" = 0, "maxAffectedRecords" = 0
WHERE id IN (SELECT id FROM reviewed_shadow_facts);

-- Only the UUID was misclassified. Keep the admin phone field and its flow edge.
WITH removed AS (
  DELETE FROM "SensitiveField" sf USING reviewed_shadow_facts f
  WHERE sf.id = 'cmxn1d5wy28mnmu3kl6v8e9b9' AND sf."endpointId" = f."endpointId"
    AND sf.direction = 'header' AND sf."jsonPath" = '$.header.x-request-id'
    AND sf."dataType" = 'cn_phone' AND sf."hitCount" = 1 AND sf."lastSeenAt" = f.last_hit
  RETURNING sf.id
)
DELETE FROM "GraphEdge" edge USING removed
WHERE edge."toType" = 'sensitive_field' AND edge."toId" = removed.id;

COMMIT;
