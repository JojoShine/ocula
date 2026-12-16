ALTER TABLE "AttackObservation"
  ADD COLUMN "sourceIp" TEXT,
  ADD COLUMN "sourceBasis" TEXT NOT NULL DEFAULT 'unknown',
  ADD COLUMN "trace" JSONB,
  ADD COLUMN "evidenceId" TEXT;
CREATE INDEX "AttackObservation_sourceIp_occurredAt_idx" ON "AttackObservation"("sourceIp","occurredAt" DESC);

-- Only explicit evidence links from live collectors. Never infer identity from timestamps or hashes.
UPDATE "AttackObservation" o SET "sourceIp"=e."sourceIp", "sourceBasis"='reported',
  "trace"=jsonb_build_object('agentId',e."agentId",'locations',e."matchedPaths")
FROM "FactEvidence" e JOIN "AgentNode" n ON n.id=e."agentId"
WHERE o."legacyEvidenceId"=e.id AND n.mode IN ('sniff','proxy','mirror')
  AND e."sourceIp" ~ '^([0-9]{1,3}\.){3}[0-9]{1,3}$'
  AND o."occurredAt" >= CURRENT_TIMESTAMP - INTERVAL '30 days';
