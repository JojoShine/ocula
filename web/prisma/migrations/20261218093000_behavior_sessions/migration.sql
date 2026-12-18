SET lock_timeout = '5s';
ALTER TABLE "ApiVisit" ADD COLUMN "download" BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE "AgentNode" ADD COLUMN "flowEpoch" TEXT;
CREATE TABLE "FlowWindow" (
  "agentId" TEXT NOT NULL REFERENCES "AgentNode"("id") ON DELETE CASCADE ON UPDATE CASCADE,
  "batchId" TEXT NOT NULL,
  "start" TIMESTAMP(3) NOT NULL,
  "at" TIMESTAMP(3) NOT NULL,
  "tx" BIGINT NOT NULL,
  "rx" BIGINT NOT NULL,
  "skipped" BIGINT NOT NULL,
  "omitted" INTEGER NOT NULL,
  "rows" JSONB NOT NULL,
  PRIMARY KEY ("agentId","batchId")
);
CREATE INDEX "FlowWindow_agentId_at_idx" ON "FlowWindow" ("agentId","at");
CREATE INDEX "FlowWindow_at_idx" ON "FlowWindow" ("at");
