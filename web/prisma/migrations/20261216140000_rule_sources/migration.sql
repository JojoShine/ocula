BEGIN;
CREATE TABLE "RuleSource" (
  "id" TEXT PRIMARY KEY,
  "name" TEXT NOT NULL,
  "url" TEXT,
  "enabled" BOOLEAN NOT NULL DEFAULT false,
  "version" INTEGER NOT NULL,
  "digest" TEXT NOT NULL,
  "etag" TEXT,
  "bytes" INTEGER NOT NULL,
  "checkedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "syncedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "lastError" TEXT,
  "revision" INTEGER NOT NULL DEFAULT 0
);
CREATE UNIQUE INDEX "RuleSource_name_key" ON "RuleSource"("name");
CREATE UNIQUE INDEX "RuleSource_url_key" ON "RuleSource"("url");
ALTER TABLE "RiskRule" ADD COLUMN "sourceId" TEXT REFERENCES "RuleSource"("id") ON DELETE RESTRICT ON UPDATE CASCADE;
CREATE INDEX "RiskRule_sourceId_idx" ON "RiskRule"("sourceId");
CREATE TRIGGER rule_source_toggled AFTER UPDATE OF enabled ON "RuleSource"
FOR EACH ROW WHEN (OLD.enabled IS DISTINCT FROM NEW.enabled) EXECUTE FUNCTION bump_rule_revision();
COMMIT;
