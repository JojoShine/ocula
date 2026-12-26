CREATE TABLE "HostLogEvidence" (
  "alertId" TEXT NOT NULL REFERENCES "HostAlert"("id") ON DELETE CASCADE ON UPDATE CASCADE,
  "slot" TEXT NOT NULL,
  "sampledAt" TIMESTAMP(3) NOT NULL,
  "expiresAt" TIMESTAMP(3) NOT NULL,
  "hits" INTEGER NOT NULL,
  "sealed" JSONB NOT NULL,
  PRIMARY KEY ("alertId","slot")
);
CREATE INDEX "HostLogEvidence_expiresAt_idx" ON "HostLogEvidence"("expiresAt");
