-- CreateTable
CREATE TABLE "GuardBinding" (
    "host" TEXT NOT NULL,
    "agentId" TEXT NOT NULL,
    "lastSync" TIMESTAMP(3),
    "applied" TEXT,
    "firewall" BOOLEAN NOT NULL DEFAULT false,

    CONSTRAINT "GuardBinding_pkey" PRIMARY KEY ("host","agentId")
);

-- CreateIndex
CREATE INDEX "GuardBinding_agentId_idx" ON "GuardBinding"("agentId");

-- AddForeignKey
ALTER TABLE "GuardBinding" ADD CONSTRAINT "GuardBinding_host_fkey" FOREIGN KEY ("host") REFERENCES "GuardSite"("host") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "GuardBinding" ADD CONSTRAINT "GuardBinding_agentId_fkey" FOREIGN KEY ("agentId") REFERENCES "AgentNode"("id") ON DELETE CASCADE ON UPDATE CASCADE;
