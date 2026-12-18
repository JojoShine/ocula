SET lock_timeout = '5s';
-- AlterTable
ALTER TABLE "ApiVisit" ADD COLUMN     "classConfidence" TEXT NOT NULL DEFAULT 'low',
ADD COLUMN     "classReason" TEXT NOT NULL DEFAULT '',
ADD COLUMN     "clientType" TEXT NOT NULL DEFAULT 'unknown',
ADD COLUMN     "predicted" TEXT NOT NULL DEFAULT 'unknown';

-- AlterTable
ALTER TABLE "AgentNode" ADD COLUMN     "flowDNS" BOOLEAN NOT NULL DEFAULT false,
ADD COLUMN     "flowProcess" BOOLEAN NOT NULL DEFAULT false;

-- CreateTable
CREATE TABLE "TrafficOverride" (
    "agentId" TEXT NOT NULL,
    "endpointId" TEXT NOT NULL,
    "clientType" TEXT NOT NULL,
    "category" TEXT NOT NULL,
    "note" TEXT NOT NULL,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "TrafficOverride_pkey" PRIMARY KEY ("agentId","endpointId","clientType")
);

-- CreateTable
CREATE TABLE "ObservationRisk" (
    "id" TEXT NOT NULL,
    "key" TEXT NOT NULL,
    "agentId" TEXT NOT NULL,
    "kind" TEXT NOT NULL,
    "subject" TEXT NOT NULL,
    "codes" TEXT[],
    "evidence" JSONB NOT NULL,
    "firstAt" TIMESTAMP(3) NOT NULL,
    "lastAt" TIMESTAMP(3) NOT NULL,
    "status" TEXT NOT NULL DEFAULT 'open',
    "note" TEXT NOT NULL DEFAULT '',

    CONSTRAINT "ObservationRisk_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "EgressAllow" (
    "agentId" TEXT NOT NULL,
    "subject" TEXT NOT NULL,
    "until" TIMESTAMP(3) NOT NULL,
    "reason" TEXT NOT NULL,

    CONSTRAINT "EgressAllow_pkey" PRIMARY KEY ("agentId","subject")
);

-- CreateTable
CREATE TABLE "EgressSample" (
    "agentId" TEXT NOT NULL,
    "batchId" TEXT NOT NULL,
    "subject" TEXT NOT NULL,
    "remote" TEXT NOT NULL,
    "port" INTEGER NOT NULL,
    "protocol" TEXT NOT NULL,
    "at" TIMESTAMP(3) NOT NULL,
    "first" TIMESTAMP(3) NOT NULL,
    "since" TIMESTAMP(3) NOT NULL,
    "domain" TEXT,
    "process" TEXT,
    "tx" BIGINT NOT NULL,
    "rx" BIGINT NOT NULL,
    "localPort" INTEGER NOT NULL,
    "groups" INTEGER NOT NULL,

    CONSTRAINT "EgressSample_pkey" PRIMARY KEY ("agentId","batchId","subject")
);

-- CreateIndex
CREATE UNIQUE INDEX "ObservationRisk_key_key" ON "ObservationRisk"("key");

-- CreateIndex
CREATE INDEX "ObservationRisk_kind_lastAt_idx" ON "ObservationRisk"("kind", "lastAt");

-- CreateIndex
CREATE INDEX "ObservationRisk_agentId_subject_lastAt_idx" ON "ObservationRisk"("agentId", "subject", "lastAt");

-- CreateIndex
CREATE INDEX "EgressSample_agentId_subject_at_idx" ON "EgressSample"("agentId", "subject", "at");

-- CreateIndex
CREATE INDEX "EgressSample_at_idx" ON "EgressSample"("at");

