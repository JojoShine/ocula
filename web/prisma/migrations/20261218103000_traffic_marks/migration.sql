CREATE TABLE "TrafficMark" (
  "id" TEXT PRIMARY KEY,
  "agentId" TEXT NOT NULL,
  "spec" JSONB NOT NULL,
  "enabled" BOOLEAN NOT NULL DEFAULT true,
  "revision" INTEGER NOT NULL DEFAULT 1,
  "startsAt" TIMESTAMP(3) NOT NULL,
  "until" TIMESTAMP(3),
  "updatedAt" TIMESTAMP(3) NOT NULL
);
CREATE INDEX "TrafficMark_agentId_enabled_idx" ON "TrafficMark"("agentId","enabled");

