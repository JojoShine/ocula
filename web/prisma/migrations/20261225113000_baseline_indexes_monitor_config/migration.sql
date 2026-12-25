-- Improve baseline list & recovery query performance and support richer service monitor check options
CREATE INDEX IF NOT EXISTS "BaselineSample_objectId_decision_idx" ON "BaselineSample"("objectId", "decision");
CREATE INDEX IF NOT EXISTS "BaselineSample_objectId_priority_at_idx" ON "BaselineSample"("objectId", "priority", "at");
ALTER TABLE "ServiceMonitor" ADD COLUMN IF NOT EXISTS "config" JSONB NOT NULL DEFAULT '{}';
