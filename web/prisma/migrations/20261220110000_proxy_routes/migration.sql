-- AlterTable
ALTER TABLE "ApiVisit" ADD COLUMN     "backendPath" TEXT,
ADD COLUMN     "backendPort" INTEGER,
ADD COLUMN     "proxyRouteId" TEXT;

-- CreateTable
CREATE TABLE "ProxyRoute" (
    "id" TEXT NOT NULL,
    "businessId" TEXT NOT NULL,
    "agentId" TEXT NOT NULL,
    "host" TEXT NOT NULL,
    "port" INTEGER NOT NULL,
    "backendPrefix" TEXT NOT NULL,
    "publicPrefix" TEXT NOT NULL,
    "packetRevision" TEXT,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "ProxyRoute_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE INDEX "ProxyRoute_businessId_idx" ON "ProxyRoute"("businessId");

-- CreateIndex
CREATE UNIQUE INDEX "ProxyRoute_agentId_host_port_backendPrefix_key" ON "ProxyRoute"("agentId", "host", "port", "backendPrefix");

-- CreateIndex
CREATE INDEX "ApiVisit_proxyRouteId_occurredAt_idx" ON "ApiVisit"("proxyRouteId", "occurredAt");

-- AddForeignKey
ALTER TABLE "ProxyRoute" ADD CONSTRAINT "ProxyRoute_businessId_fkey" FOREIGN KEY ("businessId") REFERENCES "BusinessSystem"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "ProxyRoute" ADD CONSTRAINT "ProxyRoute_agentId_fkey" FOREIGN KEY ("agentId") REFERENCES "AgentNode"("id") ON DELETE CASCADE ON UPDATE CASCADE;

