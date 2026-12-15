ALTER TABLE "AgentNode" ADD COLUMN "logCollection" JSONB;
ALTER TABLE "AgentLogSourceProbe" ADD COLUMN "source" JSONB;

CREATE TABLE "AgentLogStream" (
    "agentId" TEXT NOT NULL,
    "streamId" TEXT NOT NULL,
    "sequence" INTEGER NOT NULL DEFAULT 0,
    "digest" TEXT NOT NULL DEFAULT '',
    CONSTRAINT "AgentLogStream_pkey" PRIMARY KEY ("agentId", "streamId"),
    CONSTRAINT "AgentLogStream_agentId_fkey" FOREIGN KEY ("agentId")
        REFERENCES "AgentNode"("id") ON DELETE CASCADE ON UPDATE CASCADE
);
