UPDATE "RiskRule"
SET "description" = '单次响应的 L3/L4 级敏感数据达到 20 条，手机号按不同号码计数。',
    "updatedAt" = now()
WHERE "code" = 'BULK_SENSITIVE_EXPORT' AND "isBuiltin"
  AND "description" IN (
    '单次响应返回 20 条及以上 L3/L4 级敏感数据命中。',
    '单次 API 响应中批量返回 20 条及以上敏感数据记录，极易被滥用于批量拖库或越权拉取。'
  );
