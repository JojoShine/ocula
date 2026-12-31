CREATE TABLE "EastWestPolicy" (
    "agentId" TEXT NOT NULL REFERENCES "AgentNode"("id") ON DELETE CASCADE ON UPDATE CASCADE,
    "subject" TEXT NOT NULL,
    "decision" TEXT NOT NULL CHECK ("decision" IN ('allow', 'review', 'deny')),
    "note" TEXT NOT NULL,
    "revision" INTEGER NOT NULL DEFAULT 1,
    "updatedAt" TIMESTAMP(3) NOT NULL,
    PRIMARY KEY ("agentId", "subject")
);
