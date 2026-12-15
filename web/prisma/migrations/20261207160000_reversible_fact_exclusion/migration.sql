BEGIN;

ALTER TABLE "RiskFact"
  ADD COLUMN IF NOT EXISTS "excludedAt" TIMESTAMP(3),
  ADD COLUMN IF NOT EXISTS "excludedReason" TEXT,
  ADD COLUMN IF NOT EXISTS "supersededByFactId" TEXT;

CREATE INDEX IF NOT EXISTS "RiskFact_excludedAt_status_priorityScore_idx"
  ON "RiskFact"("excludedAt", "status", "priorityScore" DESC);

-- 1. Already marked as false_positive
UPDATE "RiskFact" f
SET "excludedAt" = NOW(),
    "excludedReason" = 'false_positive_marked'
WHERE f."excludedAt" IS NULL
  AND f.status = 'false_positive';

-- 2. Belongs to an inventory-excluded asset
UPDATE "RiskFact" f
SET "excludedAt" = NOW(),
    "excludedReason" = 'asset_inventory_excluded'
FROM "Asset" a
WHERE f."assetId" = a.id
  AND f."excludedAt" IS NULL
  AND a."inventoryExcluded" = true;

-- 3. No valid linked FactEvidence
UPDATE "RiskFact" f
SET "excludedAt" = NOW(),
    "excludedReason" = 'no_valid_evidence'
WHERE f."excludedAt" IS NULL
  AND NOT EXISTS (
    SELECT 1 FROM "FactEvidence" e WHERE e."factId" = f.id
  );

-- 4. Duplicate per-path 404 burst alerts superseded by a representative AUTOMATED_REDTEAM_BURST fact
UPDATE "RiskFact" f
SET "excludedAt" = NOW(),
    "excludedReason" = 'duplicate_burst_superseded',
    "supersededByFactId" = (
      SELECT rep.id
      FROM "RiskFact" rep
      JOIN "RiskRule" rep_rule ON rep_rule.id = rep."ruleId"
      WHERE rep."assetId" = f."assetId"
        AND rep.id <> f.id
        AND rep."excludedAt" IS NULL
        AND rep_rule.code = 'AUTOMATED_REDTEAM_BURST'
        AND NOT (
          rep.status IN ('fixed', 'mitigated')
          AND (
            COALESCE(rep."resolutionNote", '') LIKE '%逐路径重复告警%'
            OR COALESCE(rep."resolutionNote", '') LIKE '%已保留一条代表记录%'
          )
        )
      ORDER BY rep."priorityScore" DESC, rep."lastSeenAt" DESC
      LIMIT 1
    )
FROM "RiskRule" r
WHERE f."ruleId" = r.id
  AND f."excludedAt" IS NULL
  AND r.code = 'AUTOMATED_REDTEAM_BURST'
  AND f.status IN ('fixed', 'mitigated')
  AND (
    f."resolutionNote" LIKE '%逐路径重复告警%'
    OR f."resolutionNote" LIKE '%已保留一条代表记录%'
  );

-- 5a. Legacy fixed/mitigated records superseded by a primary fact on the same endpoint/login flow
UPDATE "RiskFact" f
SET "excludedAt" = NOW(),
    "excludedReason" = 'superseded_by_primary_fact',
    "supersededByFactId" = (
      SELECT primary_fact.id
      FROM "RiskFact" primary_fact
      JOIN "RiskRule" primary_rule ON primary_rule.id = primary_fact."ruleId"
      WHERE primary_fact."assetId" = f."assetId"
        AND primary_fact."endpointId" = f."endpointId"
        AND primary_fact.id <> f.id
        AND primary_fact."excludedAt" IS NULL
        AND NOT (
          primary_fact.status IN ('fixed', 'mitigated')
          AND (
            COALESCE(primary_fact."resolutionNote", '') LIKE '%原记录命中会话 JWT%'
            OR COALESCE(primary_fact."resolutionNote", '') LIKE '%身份校验缺失由同接口%'
            OR COALESCE(primary_fact."resolutionNote", '') LIKE '%在登录主记录跟踪%'
          )
        )
      ORDER BY
        CASE WHEN primary_rule.code = 'UNAUTH_SENSITIVE_PLAINTEXT' THEN 0 ELSE 1 END,
        primary_fact."priorityScore" DESC,
        primary_fact."lastSeenAt" DESC
      LIMIT 1
    )
WHERE f."excludedAt" IS NULL
  AND f.status IN ('fixed', 'mitigated')
  AND (
    f."resolutionNote" LIKE '%原记录命中会话 JWT%'
    OR f."resolutionNote" LIKE '%身份校验缺失由同接口%'
    OR f."resolutionNote" LIKE '%在登录主记录跟踪%'
  );

-- 5b. Reviewed normal login/JWT issuance flow (preserving real fixed vulnerabilities mentioning 校验缺失 / 已部署)
UPDATE "RiskFact" f
SET "excludedAt" = NOW(),
    "excludedReason" = 'reviewed_normal_auth_flow'
WHERE f."excludedAt" IS NULL
  AND f.status IN ('fixed', 'mitigated')
  AND (
    f."resolutionNote" LIKE '%已核对站点登录校验%'
    OR f."resolutionNote" LIKE '%已核对生产登录路径%'
    OR f."resolutionNote" LIKE '%已识别为站点登录接口%'
    OR f."resolutionNote" LIKE '%已识别为访客 OWL 登录接口%'
  )
  AND f."resolutionNote" NOT LIKE '%校验缺失%'
  AND f."resolutionNote" NOT LIKE '%已部署%';

-- 5c. Legacy detector false positives matching password policy config enums
UPDATE "RiskFact" f
SET "excludedAt" = NOW(),
    "excludedReason" = 'legacy_config_enum_false_positive'
WHERE f."excludedAt" IS NULL
  AND f.status IN ('fixed', 'mitigated')
  AND (
    f."resolutionNote" LIKE '%密码策略枚举%'
    OR f."resolutionNote" LIKE '%密码策略字段%'
  );

-- 5d. Legacy detector false positives treating signed preview URLs as unauthenticated
UPDATE "RiskFact" f
SET "excludedAt" = NOW(),
    "excludedReason" = 'legacy_signed_preview_false_positive'
WHERE f."excludedAt" IS NULL
  AND f.status IN ('fixed', 'mitigated')
  AND f."resolutionNote" LIKE '%原告警把签名路径当成了无鉴权请求%';

-- 5e. Reviewed signed prototype preview sandbox JS mock-data assets (strictly scoped)
UPDATE "RiskFact" f
SET "excludedAt" = NOW(),
    "excludedReason" = 'legacy_signed_preview_mock_asset'
FROM "Asset" a,
     "ApiEndpoint" e,
     "RiskRule" r
WHERE f."assetId" = a.id
  AND f."endpointId" = e.id
  AND f."ruleId" = r.id
  AND f."excludedAt" IS NULL
  AND f.status = 'observing'
  AND a.host = 'tbtparent.me'
  AND r.code = 'SHADOW_API_SENSITIVE_FLOW'
  AND e.method = 'GET'
  AND e."normalizedPath" LIKE '/task-sprite/library/preview-sandbox/%/bundle/prototype/js/%'
  AND (
    e."normalizedPath" LIKE '%/bundle/prototype/js/mock-data.js'
    OR e."normalizedPath" LIKE '%/bundle/prototype/js/data.js'
  )
  AND COALESCE(f."resolutionNote", '') LIKE '%已核对生产预览签名校验%'
  AND EXISTS (
    SELECT 1
    FROM "FactEvidence" ev
    WHERE ev."factId" = f.id
      AND (
        COALESCE(ev."maskedResponseSnippet", '') LIKE '%原型演示%'
        OR COALESCE(ev."maskedResponseSnippet", '') LIKE '%Mock 数据层%'
        OR COALESCE(ev."maskedResponseSnippet", '') LIKE '%虚构数据%'
      )
  );

COMMIT;
