BEGIN;
SET LOCAL lock_timeout='5s';
ALTER TABLE "SensitiveField"
  ADD COLUMN "reviewState" TEXT NOT NULL DEFAULT 'active',
  ADD COLUMN "reviewRevision" INTEGER NOT NULL DEFAULT 0,
  ADD COLUMN "reviewReason" TEXT,
  ADD COLUMN "reviewBatch" TEXT,
  ADD COLUMN "detectorVersion" TEXT,
  ADD COLUMN "lastAgentId" TEXT,
  ADD COLUMN "signalRank" INTEGER NOT NULL DEFAULT 0;
CREATE INDEX "SensitiveField_reviewState_endpointId_idx" ON "SensitiveField"("reviewState","endpointId");
ALTER TABLE "ApiVisit"
  ADD COLUMN "peerIp" TEXT,
  ADD COLUMN "sourceBasis" TEXT NOT NULL DEFAULT 'unknown',
  ADD COLUMN "trafficClass" TEXT NOT NULL DEFAULT 'unknown',
  ADD COLUMN "uaSeen" BOOLEAN,
  ADD COLUMN "identitySeen" BOOLEAN,
  ADD COLUMN "learnable" BOOLEAN NOT NULL DEFAULT false;
COMMIT;
