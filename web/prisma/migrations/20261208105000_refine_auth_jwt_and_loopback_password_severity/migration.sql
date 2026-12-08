BEGIN;

-- 1. Reversibly exclude open/reopened UNAUTH_SENSITIVE_PLAINTEXT facts on auth/login issuance
--    routes whose linked evidences exclusively matched JWT (preserving real PII/secret leaks
--    and reviewed vulnerability records mentioning 校验缺失 / 已部署).
UPDATE "RiskFact" f
SET "excludedAt" = NOW(),
    "excludedReason" = 'benign_auth_jwt_issuance'
FROM "RiskRule" r,
     "ApiEndpoint" e
WHERE f."ruleId" = r.id
  AND f."endpointId" = e.id
  AND r.code = 'UNAUTH_SENSITIVE_PLAINTEXT'
  AND f."excludedAt" IS NULL
  AND f.status IN ('open', 'reopened')
  AND e."normalizedPath" ~* '(^|/)(auth|login|signin|sign-in|token|oauth|session)(/|$)'
  AND COALESCE(f."resolutionNote", '') NOT LIKE '%校验缺失%'
  AND COALESCE(f."resolutionNote", '') NOT LIKE '%已部署%'
  AND EXISTS (
    SELECT 1
    FROM "FactEvidence" ev
    WHERE ev."factId" = f.id
  )
  AND NOT EXISTS (
    SELECT 1
    FROM "FactEvidence" ev
    WHERE ev."factId" = f.id
      AND ev."matchedDataTypes" IS DISTINCT FROM ARRAY['jwt']::text[]
  );

-- 2. Downgrade loopback-only CLEARTEXT_PASSWORD_TRANSPORT facts from high to low severity
--    with capped priorityScore and an explicit hardening title, while preserving any fact
--    backed by non-loopback plaintext HTTP evidence at high severity.
UPDATE "RiskFact" f
SET severity = 'low',
    "priorityScore" = LEAST("priorityScore", 28),
    title = '登录密码经 HTTPS 后本机回环明文转发（建议前端加密加固） (' || e.method || ' ' || e."normalizedPath" || ')'
FROM "RiskRule" r,
     "ApiEndpoint" e
WHERE f."ruleId" = r.id
  AND f."endpointId" = e.id
  AND r.code = 'CLEARTEXT_PASSWORD_TRANSPORT'
  AND f."excludedAt" IS NULL
  AND f.severity = 'high'
  AND EXISTS (
    SELECT 1
    FROM "FactEvidence" ev
    WHERE ev."factId" = f.id
      AND (
        ev."maskedRequestJson" #>> '{plaintextHttp,scope}' = 'loopback'
        OR ev."maskedRequestJson"->>'transport' = 'loopback_http'
      )
  )
  AND NOT EXISTS (
    SELECT 1
    FROM "FactEvidence" ev
    WHERE ev."factId" = f.id
      AND (
        ev."maskedRequestJson" #>> '{plaintextHttp,scope}' = 'non_loopback'
        OR (
          ev."maskedRequestJson" ? 'transport'
          AND ev."maskedRequestJson"->>'transport' <> 'loopback_http'
        )
      )
  );

COMMIT;
