-- AlterTable
ALTER TABLE "ApiEndpoint" ADD COLUMN     "businessId" TEXT;

-- CreateTable
CREATE TABLE "BusinessSystem" (
    "id" TEXT NOT NULL,
    "name" TEXT NOT NULL,
    "owner" TEXT NOT NULL,
    "unit" TEXT NOT NULL,
    "environment" TEXT NOT NULL,
    "importance" TEXT NOT NULL,
    "rules" JSONB NOT NULL,

    CONSTRAINT "BusinessSystem_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "_AgentNodeToBusinessSystem" (
    "A" TEXT NOT NULL,
    "B" TEXT NOT NULL,

    CONSTRAINT "_AgentNodeToBusinessSystem_AB_pkey" PRIMARY KEY ("A","B")
);

-- CreateTable
CREATE TABLE "_BusinessSystemToSshDevice" (
    "A" TEXT NOT NULL,
    "B" TEXT NOT NULL,

    CONSTRAINT "_BusinessSystemToSshDevice_AB_pkey" PRIMARY KEY ("A","B")
);

-- CreateTable
CREATE TABLE "_BusinessSystemToServiceMonitor" (
    "A" TEXT NOT NULL,
    "B" TEXT NOT NULL,

    CONSTRAINT "_BusinessSystemToServiceMonitor_AB_pkey" PRIMARY KEY ("A","B")
);

-- CreateIndex
CREATE UNIQUE INDEX "BusinessSystem_name_key" ON "BusinessSystem"("name");

-- CreateIndex
CREATE INDEX "_AgentNodeToBusinessSystem_B_index" ON "_AgentNodeToBusinessSystem"("B");

-- CreateIndex
CREATE INDEX "_BusinessSystemToSshDevice_B_index" ON "_BusinessSystemToSshDevice"("B");

-- CreateIndex
CREATE INDEX "_BusinessSystemToServiceMonitor_B_index" ON "_BusinessSystemToServiceMonitor"("B");

-- CreateIndex
CREATE INDEX "ApiEndpoint_businessId_idx" ON "ApiEndpoint"("businessId");

-- AddForeignKey
ALTER TABLE "ApiEndpoint" ADD CONSTRAINT "ApiEndpoint_businessId_fkey" FOREIGN KEY ("businessId") REFERENCES "BusinessSystem"("id") ON DELETE SET NULL ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "_AgentNodeToBusinessSystem" ADD CONSTRAINT "_AgentNodeToBusinessSystem_A_fkey" FOREIGN KEY ("A") REFERENCES "AgentNode"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "_AgentNodeToBusinessSystem" ADD CONSTRAINT "_AgentNodeToBusinessSystem_B_fkey" FOREIGN KEY ("B") REFERENCES "BusinessSystem"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "_BusinessSystemToSshDevice" ADD CONSTRAINT "_BusinessSystemToSshDevice_A_fkey" FOREIGN KEY ("A") REFERENCES "BusinessSystem"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "_BusinessSystemToSshDevice" ADD CONSTRAINT "_BusinessSystemToSshDevice_B_fkey" FOREIGN KEY ("B") REFERENCES "SshDevice"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "_BusinessSystemToServiceMonitor" ADD CONSTRAINT "_BusinessSystemToServiceMonitor_A_fkey" FOREIGN KEY ("A") REFERENCES "BusinessSystem"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "_BusinessSystemToServiceMonitor" ADD CONSTRAINT "_BusinessSystemToServiceMonitor_B_fkey" FOREIGN KEY ("B") REFERENCES "ServiceMonitor"("id") ON DELETE CASCADE ON UPDATE CASCADE;

