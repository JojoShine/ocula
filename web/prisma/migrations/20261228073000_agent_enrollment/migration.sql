CREATE TABLE "AgentEnrollment" (
  "digest" TEXT PRIMARY KEY,
  "name" TEXT NOT NULL,
  "mode" TEXT NOT NULL,
  "platform" TEXT NOT NULL,
  "expiresAt" TIMESTAMP(3) NOT NULL
);
CREATE INDEX "AgentEnrollment_expiresAt_idx" ON "AgentEnrollment"("expiresAt");
