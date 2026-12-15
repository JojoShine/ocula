CREATE TABLE "AgentLogSourceProbe" (
    "agentId" TEXT NOT NULL,
    "requestId" TEXT NOT NULL,
    "action" TEXT NOT NULL,
    "path" TEXT,
    "result" JSONB,
    "expiresAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "AgentLogSourceProbe_pkey" PRIMARY KEY ("agentId")
);

ALTER TABLE "AgentLogSourceProbe" ADD CONSTRAINT "AgentLogSourceProbe_agentId_fkey"
    FOREIGN KEY ("agentId") REFERENCES "AgentNode"("id") ON DELETE CASCADE ON UPDATE CASCADE;
