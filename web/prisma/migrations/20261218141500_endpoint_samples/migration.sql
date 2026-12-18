-- AlterTable
ALTER TABLE "ApiVisit" ADD COLUMN     "passwordCheck" TEXT;

-- AlterTable
ALTER TABLE "AgentNode" ADD COLUMN     "samplePackets" BOOLEAN NOT NULL DEFAULT false;

-- CreateTable
CREATE TABLE "EndpointSample" (
    "id" TEXT NOT NULL,
    "endpointId" TEXT NOT NULL,
    "agentId" TEXT NOT NULL,
    "authType" TEXT NOT NULL,
    "httpStatus" INTEGER NOT NULL,
    "occurredAt" TIMESTAMP(3) NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "expiresAt" TIMESTAMP(3) NOT NULL,
    "passwordCheck" TEXT,
    "ciphertext" TEXT,
    "iv" TEXT,
    "authTag" TEXT,

    CONSTRAINT "EndpointSample_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE INDEX "EndpointSample_endpointId_createdAt_idx" ON "EndpointSample"("endpointId", "createdAt");

-- CreateIndex
CREATE INDEX "EndpointSample_expiresAt_idx" ON "EndpointSample"("expiresAt");

-- AddForeignKey
ALTER TABLE "EndpointSample" ADD CONSTRAINT "EndpointSample_endpointId_fkey" FOREIGN KEY ("endpointId") REFERENCES "ApiEndpoint"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "EndpointSample" ADD CONSTRAINT "EndpointSample_agentId_fkey" FOREIGN KEY ("agentId") REFERENCES "AgentNode"("id") ON DELETE CASCADE ON UPDATE CASCADE;

