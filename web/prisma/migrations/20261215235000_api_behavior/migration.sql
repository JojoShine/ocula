ALTER TABLE "ApiEndpoint" ADD COLUMN "firstVisitAt" TIMESTAMP(3), ADD COLUMN "lastVisitAt" TIMESTAMP(3);

CREATE TABLE "ApiVisit" (
  "id" TEXT PRIMARY KEY,
  "endpointId" TEXT NOT NULL REFERENCES "ApiEndpoint"("id") ON DELETE CASCADE ON UPDATE CASCADE,
  "occurredAt" TIMESTAMP(3) NOT NULL,
  "agentId" TEXT NOT NULL,
  "fingerprint" TEXT NOT NULL,
  "actor" TEXT,
  "ip" TEXT,
  "bytes" INTEGER NOT NULL,
  "sensitive" INTEGER NOT NULL,
  "hashes" TEXT[] NOT NULL,
  "incomplete" BOOLEAN NOT NULL,
  "anonymous" BOOLEAN NOT NULL,
  "resumed" BOOLEAN NOT NULL,
  "alerts" JSONB NOT NULL
);
CREATE INDEX "ApiVisit_endpointId_occurredAt_idx" ON "ApiVisit" ("endpointId", "occurredAt");
CREATE INDEX "ApiVisit_occurredAt_idx" ON "ApiVisit" ("occurredAt");
