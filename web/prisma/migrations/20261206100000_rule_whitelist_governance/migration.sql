-- AlterTable: RiskRule governance fields (rule versioning, observe mode, local override protection)
ALTER TABLE "RiskRule"
    ADD COLUMN "ruleVersion" TEXT NOT NULL DEFAULT '2026.12.1',
    ADD COLUMN "mode" TEXT NOT NULL DEFAULT 'enforce',
    ADD COLUMN "localOverrideJson" JSONB,
    ADD COLUMN "baselineUpdatedAt" TIMESTAMP(3);

-- AlterTable: IngestWhitelist governance fields (TTL, hit monitoring, drift circuit-breaker)
ALTER TABLE "IngestWhitelist"
    ADD COLUMN "expiresAt" TIMESTAMP(3),
    ADD COLUMN "hitCount" INTEGER NOT NULL DEFAULT 0,
    ADD COLUMN "lastHitAt" TIMESTAMP(3),
    ADD COLUMN "status" TEXT NOT NULL DEFAULT 'active',
    ADD COLUMN "driftReason" TEXT,
    ADD COLUMN "baselineSignatureJson" JSONB;

-- CreateIndex
CREATE INDEX "RiskRule_mode_idx" ON "RiskRule"("mode");

-- CreateIndex
CREATE INDEX "IngestWhitelist_status_idx" ON "IngestWhitelist"("status");

-- CreateIndex
CREATE INDEX "IngestWhitelist_expiresAt_idx" ON "IngestWhitelist"("expiresAt");
