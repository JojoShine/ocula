BEGIN;

-- Match specific reviewed historical decisions, not every record marked fixed.
CREATE TEMP TABLE reviewed_false_facts ON COMMIT DROP AS
SELECT fact.id
FROM "RiskFact" fact
JOIN "RiskRule" rule ON rule.id = fact."ruleId"
JOIN "Asset" asset ON asset.id = fact."assetId"
JOIN "ApiEndpoint" endpoint ON endpoint.id = fact."endpointId"
WHERE fact.source = 'passive_traffic' AND NOT asset."inventoryExcluded"
AND (
  (
    rule.code = 'AUTOMATED_REDTEAM_BURST' AND fact.status IN ('fixed', 'observing')
    AND fact."resolutionNote" IN (
      '同一来源同轮自动探测产生的逐路径重复告警。各请求均返回 HTTP 404，已保留一条代表记录和全部历史证据。',
      '已复核为同一来源的一轮自动探测。586 条保留证据均为 HTTP 404，按一次行为事件跟踪。原始告警和证据保留。'
    )
    AND EXISTS (SELECT 1 FROM "FactEvidence" ev WHERE ev."factId" = fact.id)
    AND NOT EXISTS (SELECT 1 FROM "FactEvidence" ev WHERE ev."factId" = fact.id AND ev."httpStatus" <> 404)
  ) OR (
    fact.status = 'fixed' AND asset.host IN ('tbtparent.me', 'www.counttech.cloud')
    AND rule.code IN ('EXCESSIVE_PII_EXPOSURE', 'SECRET_KEY_RESPONSE_LEAK',
                      'SHADOW_API_SENSITIVE_FLOW', 'UNAUTH_SENSITIVE_PLAINTEXT')
    AND fact."resolutionNote" IN (
      '已核对生产预览接口。读取前会验证预览链接签名、有效期和所属版本。原告警把签名路径当成了无鉴权请求。',
      '已核对站点登录校验。成功响应输出当前会话 JWT。',
      '已识别为站点登录接口。记录命中登录提交的凭据字段和成功签发的会话 JWT。',
      '已识别为访客 OWL 登录接口。记录命中登录提交字段和认证成功后当前用户的会话资料。',
      '已核对 OWL 生产配置接口。字段含义为密码策略枚举。',
      '已核对生产登录路径。密码和验证码验证通过后返回当前用户资料。',
      '已核对生产登录路径。密码和验证码验证通过后返回当前用户资料及会话令牌。所录证据中的三种类型包含会话令牌。',
      '已识别访客系统的公开登录接口。身份校验缺失由同接口的已确认鉴权风险跟踪。',
      '原记录命中会话 JWT。实际问题是签发前身份校验缺失，已关联同接口的已确认鉴权风险。保留原证据。',
      '已核对 OWL 生产配置模型。此证据命中公开登录页读取的密码策略字段。',
      '已核对 OWL 生产配置模型。password_policy 为密码策略枚举，旧探测器误将配置字段识别为密码。',
      '已确认是访客申请的登记接口。证据命中业务提交字段，身份签发问题在登录主记录跟踪。',
      '已确认是访客系统的登记接口。手机号取自当前会话，身份签发问题在登录主记录跟踪。',
      '已核对生产登录路径和已脱敏证据。密码和验证码验证通过后签发当前会话 JWT。',
      '已确认是访客系统的登记接口。读取由当前会话身份绑定，身份签发对访客资料的影响在登录主记录跟踪。'
    )
  ) OR (
    rule.code = 'SHADOW_API_SENSITIVE_FLOW' AND endpoint."observedPort" = 0
    AND (
      (
        asset.host = 'tbtparent.me' AND endpoint.method = 'POST'
        AND (endpoint."normalizedPath" = '/surveys/api/auth/login' AND fact.status = 'open'
          OR endpoint."normalizedPath" = '/task-sprite/admin/login' AND fact.status = 'confirmed'
             AND fact."resolutionNote" = '修改账号密码登录请求一次性挑战，后续不代入密码明文')
        AND EXISTS (SELECT 1 FROM "FactEvidence" ev WHERE ev."factId" = fact.id)
        AND NOT EXISTS (
          SELECT 1 FROM "FactEvidence" ev WHERE ev."factId" = fact.id
            AND (ev."matchedPaths" <> ARRAY['$.password'] OR ev."matchedDataTypes" <> ARRAY['password'])
        )
      ) OR (
        asset.host = 'www.counttech.cloud' AND endpoint.method = 'GET'
        AND endpoint."normalizedPath" = '/api/visitor/list' AND fact.status = 'open'
      )
    )
  )
);

CREATE TEMP TABLE reviewed_config_fields ON COMMIT DROP AS
SELECT field.id FROM "SensitiveField" field
JOIN "ApiEndpoint" endpoint ON endpoint.id = field."endpointId"
JOIN "Asset" asset ON asset.id = endpoint."assetId"
WHERE asset.host = 'tbtparent.me' AND NOT asset."inventoryExcluded"
  AND endpoint.method = 'GET' AND endpoint."normalizedPath" = '/api/system/system-config'
  AND endpoint."observedPort" = 0 AND field.direction = 'response_body'
  AND field."jsonPath" = '$.data.password_policy' AND field."dataType" = 'password';

DELETE FROM "GraphEdge" edge
WHERE (edge."toType" = 'fact' AND edge."toId" IN (SELECT id FROM reviewed_false_facts))
   OR (edge."fromType" = 'fact' AND edge."fromId" IN (SELECT id FROM reviewed_false_facts))
   OR (edge."toType" = 'sensitive_field' AND edge."toId" IN (SELECT id FROM reviewed_config_fields));
DELETE FROM "RiskFact" fact USING reviewed_false_facts reviewed WHERE fact.id = reviewed.id;
DELETE FROM "SensitiveField" field USING reviewed_config_fields reviewed WHERE field.id = reviewed.id;

UPDATE "ApiEndpoint" endpoint SET "isShadow" = false
FROM "Asset" asset, (VALUES
  ('tbtparent.me', 'POST', '/api/auth'),
  ('tbtparent.me', 'GET', '/api/system/system-config'),
  ('tbtparent.me', 'POST', '/surveys/api/auth/login'),
  ('tbtparent.me', 'POST', '/task-sprite/admin/login'),
  ('www.counttech.cloud', 'POST', '/api/auth/login'),
  ('www.counttech.cloud', 'POST', '/api/user/auth'),
  ('www.counttech.cloud', 'GET', '/api/user/info'),
  ('www.counttech.cloud', 'POST', '/api/visitor/apply'),
  ('www.counttech.cloud', 'GET', '/api/visitor/latest-record'),
  ('www.counttech.cloud', 'GET', '/api/visitor/list')
) reviewed(host, method, path)
WHERE asset.id = endpoint."assetId" AND NOT asset."inventoryExcluded"
  AND asset.host = reviewed.host AND endpoint.method = reviewed.method
  AND endpoint."normalizedPath" = reviewed.path AND endpoint."observedPort" = 0;

COMMIT;
