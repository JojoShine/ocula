-- Keep the normal learning path independent of the size of JSON evidence.
CREATE INDEX CONCURRENTLY IF NOT EXISTS "BaselineSample_learning_windows_idx"
ON "BaselineSample" ("objectId", at) INCLUDE (decision)
WHERE "incidentId" IS NULL AND period NOT LIKE '活动%' AND
  (decision IN ('ready','normal') OR
    (decision='blocked' AND coalesce((reference#>>'{traffic,values,requests}')::int,0)>0
      AND NOT blockers && ARRAY['窗口超过处理上限，统计不完整','节点采样中断或缺失','标记为持续关注']::text[]));
