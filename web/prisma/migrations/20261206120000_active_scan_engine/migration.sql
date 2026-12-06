-- AlterTable: Asset active scan authorization and target fields
ALTER TABLE "Asset"
    ADD COLUMN "scanAuthorized" BOOLEAN NOT NULL DEFAULT false,
    ADD COLUMN "scanTargetUrl" TEXT,
    ADD COLUMN "lastScannedAt" TIMESTAMP(3);

-- AlterTable: RiskFact discovery source tracking
ALTER TABLE "RiskFact"
    ADD COLUMN "source" TEXT NOT NULL DEFAULT 'passive_traffic';

-- CreateTable: ScanJob
CREATE TABLE "ScanJob" (
    "id" TEXT NOT NULL,
    "trigger" TEXT NOT NULL DEFAULT 'manual',
    "actor" TEXT NOT NULL,
    "assetIds" TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
    "profiles" TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
    "status" TEXT NOT NULL DEFAULT 'queued',
    "totalTargets" INTEGER NOT NULL DEFAULT 0,
    "requestsSent" INTEGER NOT NULL DEFAULT 0,
    "findingsCount" INTEGER NOT NULL DEFAULT 0,
    "newFactsCount" INTEGER NOT NULL DEFAULT 0,
    "summaryJson" JSONB,
    "logsJson" JSONB,
    "errorMessage" TEXT,
    "startedAt" TIMESTAMP(3),
    "finishedAt" TIMESTAMP(3),
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "ScanJob_pkey" PRIMARY KEY ("id")
);

-- CreateTable: ScanSchedule
CREATE TABLE "ScanSchedule" (
    "id" TEXT NOT NULL DEFAULT 'default',
    "name" TEXT NOT NULL DEFAULT '每周自动安全体检',
    "enabled" BOOLEAN NOT NULL DEFAULT false,
    "dayOfWeek" INTEGER NOT NULL DEFAULT 1,
    "hour" INTEGER NOT NULL DEFAULT 3,
    "minute" INTEGER NOT NULL DEFAULT 0,
    "profiles" TEXT[] NOT NULL DEFAULT ARRAY['exposures', 'headers_cors', 'tls', 'api_reverify', 'nuclei_cve']::TEXT[],
    "includeAllAuthorized" BOOLEAN NOT NULL DEFAULT true,
    "lastRunAt" TIMESTAMP(3),
    "nextRunAt" TIMESTAMP(3),
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "ScanSchedule_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE INDEX "Asset_scanAuthorized_idx" ON "Asset"("scanAuthorized");

-- CreateIndex
CREATE INDEX "RiskFact_source_idx" ON "RiskFact"("source");

-- CreateIndex
CREATE INDEX "ScanJob_status_createdAt_idx" ON "ScanJob"("status", "createdAt" DESC);

-- CreateIndex
CREATE INDEX "ScanJob_createdAt_idx" ON "ScanJob"("createdAt" DESC);
