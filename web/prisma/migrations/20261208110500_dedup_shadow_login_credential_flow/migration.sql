BEGIN;

-- Reversibly exclude open/reopened/observing SHADOW_API_SENSITIVE_FLOW facts on auth/login
-- endpoints whose evidences only matched login credentials (password/jwt) and which are
-- already tracked by an active CLEARTEXT_PASSWORD_TRANSPORT or WEAK_PASSWORD_LOGIN fact
-- on the same asset + endpoint.
UPDATE "RiskFact" f
SET "excludedAt" = NOW(),
    "excludedReason" = 'superseded_by_auth_transport_fact',
    "supersededByFactId" = (
      SELECT auth_fact.id
      FROM "RiskFact" auth_fact
      JOIN "RiskRule" auth_rule ON auth_rule.id = auth_fact."ruleId"
      WHERE auth_fact."assetId" = f."assetId"
        AND auth_fact."endpointId" = f."endpointId"
        AND auth_fact.id <> f.id
        AND auth_fact."excludedAt" IS NULL
        AND auth_fact.status <> 'false_positive'
        AND auth_rule.code IN ('CLEARTEXT_PASSWORD_TRANSPORT', 'WEAK_PASSWORD_LOGIN')
      ORDER BY
        CASE WHEN auth_rule.code = 'CLEARTEXT_PASSWORD_TRANSPORT' THEN 0 ELSE 1 END,
        auth_fact."priorityScore" DESC,
        auth_fact."lastSeenAt" DESC
      LIMIT 1
    )
FROM "RiskRule" r,
     "ApiEndpoint" e
WHERE f."ruleId" = r.id
  AND f."endpointId" = e.id
  AND r.code = 'SHADOW_API_SENSITIVE_FLOW'
  AND f."excludedAt" IS NULL
  AND f.status IN ('open', 'reopened', 'observing')
  AND e."normalizedPath" ~* '(^|/)(auth|login|signin|sign-in|token|oauth|session)(/|$)'
  AND EXISTS (
    SELECT 1
    FROM "FactEvidence" ev
    WHERE ev."factId" = f.id
  )
  AND NOT EXISTS (
    SELECT 1
    FROM "FactEvidence" ev
    WHERE ev."factId" = f.id
      AND (
        COALESCE(cardinality(ev."matchedDataTypes"), 0) = 0
        OR NOT (ev."matchedDataTypes" <@ ARRAY['password', 'jwt']::text[])
      )
  )
  AND EXISTS (
    SELECT 1
    FROM "RiskFact" auth_fact
    JOIN "RiskRule" auth_rule ON auth_rule.id = auth_fact."ruleId"
    WHERE auth_fact."assetId" = f."assetId"
      AND auth_fact."endpointId" = f."endpointId"
      AND auth_fact.id <> f.id
      AND auth_fact."excludedAt" IS NULL
      AND auth_fact.status <> 'false_positive'
      AND auth_rule.code IN ('CLEARTEXT_PASSWORD_TRANSPORT', 'WEAK_PASSWORD_LOGIN')
  );

COMMIT;
