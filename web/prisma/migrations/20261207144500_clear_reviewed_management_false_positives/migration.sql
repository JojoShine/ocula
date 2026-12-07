BEGIN;

CREATE TEMP TABLE reviewed_management_endpoints ON COMMIT DROP AS
SELECT e.id, e."normalizedPath" LIKE '%/service-monitor' AS is_monitor
FROM "ApiEndpoint" e JOIN "Asset" a ON a.id = e."assetId"
WHERE a.host = 'tbtparent.me' AND NOT a."inventoryExcluded"
  AND e.method = 'GET' AND e."observedPort" = 0
  AND e."normalizedPath" IN (
    '/custom-app/api/v1/internal/management/service-monitor',
    '/custom-app/api/v1/internal/management/operations/content/scheduled'
  );

-- These paths are signing metadata or the monitor's numeric duration metric.
CREATE TEMP TABLE reviewed_management_fields ON COMMIT DROP AS
SELECT field.id FROM "SensitiveField" field
JOIN reviewed_management_endpoints endpoint ON endpoint.id = field."endpointId"
WHERE (
    field.direction = 'header'
    AND field."jsonPath" IN ('$.header.x-management-signature', '$.header.x-management-nonce')
    AND field."dataType" IN ('bank_card', 'cn_phone')
  ) OR (
    endpoint.is_monitor AND field.direction = 'response_body'
    AND field."jsonPath" = '$.requests.durationSum' AND field."dataType" = 'cn_phone'
  );

-- A fact with any other evidence must stay available for review.
CREATE TEMP TABLE reviewed_management_facts ON COMMIT DROP AS
SELECT fact.id FROM "RiskFact" fact
JOIN reviewed_management_endpoints endpoint ON endpoint.id = fact."endpointId"
JOIN "RiskRule" rule ON rule.id = fact."ruleId"
WHERE fact.status IN ('fixed', 'false_positive') AND fact.source = 'passive_traffic'
  AND rule.code IN ('UNAUTH_SENSITIVE_PLAINTEXT', 'SHADOW_API_SENSITIVE_FLOW')
  AND EXISTS (SELECT 1 FROM "FactEvidence" evidence WHERE evidence."factId" = fact.id)
  AND NOT EXISTS (
    SELECT 1 FROM "FactEvidence" evidence
    WHERE evidence."factId" = fact.id AND NOT (
      cardinality(evidence."matchedPaths") > 0 AND cardinality(evidence."matchedDataTypes") > 0
      AND evidence."matchedPaths" <@ (
        ARRAY['$.header.x-management-signature', '$.header.x-management-nonce']
        || CASE WHEN endpoint.is_monitor THEN ARRAY['$.requests.durationSum'] ELSE ARRAY[]::TEXT[] END
      )
      AND evidence."matchedDataTypes" <@ ARRAY['bank_card', 'cn_phone']
    )
  );

UPDATE "ApiEndpoint" endpoint
SET "isShadow" = false,
    "authType" = CASE WHEN endpoint."authType" = 'none' AND EXISTS (
      SELECT 1 FROM "RiskFact" fact JOIN "FactEvidence" evidence ON evidence."factId" = fact.id
      WHERE fact."endpointId" = endpoint.id AND evidence."httpStatus" = 200
        AND evidence."maskedRequestJson"->'headerKeys' ?& ARRAY[
          'x-management-key', 'x-management-time', 'x-management-nonce',
          'x-management-actor', 'x-management-signature'
        ]
    ) THEN 'management_signature' ELSE endpoint."authType" END
FROM reviewed_management_endpoints reviewed WHERE endpoint.id = reviewed.id;

DELETE FROM "GraphEdge" edge
WHERE (edge."toType" = 'sensitive_field' AND edge."toId" IN (SELECT id FROM reviewed_management_fields))
   OR (edge."toType" = 'fact' AND edge."toId" IN (SELECT id FROM reviewed_management_facts))
   OR (edge."fromType" = 'fact' AND edge."fromId" IN (SELECT id FROM reviewed_management_facts));

DELETE FROM "SensitiveField" field USING reviewed_management_fields reviewed WHERE field.id = reviewed.id;
DELETE FROM "RiskFact" fact USING reviewed_management_facts reviewed WHERE fact.id = reviewed.id;

COMMIT;
