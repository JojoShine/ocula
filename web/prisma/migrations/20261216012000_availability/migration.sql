-- AlterTable
ALTER TABLE "HostAlert" ADD COLUMN     "monitorId" TEXT;

-- CreateTable
CREATE TABLE "ServiceMonitor" (
    "id" TEXT NOT NULL,
    "name" TEXT NOT NULL,
    "kind" TEXT NOT NULL,
    "host" TEXT NOT NULL,
    "port" INTEGER NOT NULL,
    "path" TEXT NOT NULL,
    "ifIndex" INTEGER NOT NULL,
    "sealed" TEXT,
    "paused" BOOLEAN NOT NULL DEFAULT false,
    "nextPollAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "ServiceMonitor_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "ServiceCheck" (
    "id" BIGSERIAL NOT NULL,
    "monitorId" TEXT NOT NULL,
    "at" TIMESTAMP(3) NOT NULL,
    "ok" BOOLEAN NOT NULL,
    "ms" INTEGER NOT NULL,
    "message" TEXT NOT NULL,
    "metrics" JSONB NOT NULL,

    CONSTRAINT "ServiceCheck_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE INDEX "ServiceMonitor_paused_nextPollAt_idx" ON "ServiceMonitor"("paused", "nextPollAt");

-- CreateIndex
CREATE UNIQUE INDEX "ServiceMonitor_kind_host_port_path_ifIndex_key" ON "ServiceMonitor"("kind", "host", "port", "path", "ifIndex");

-- CreateIndex
CREATE INDEX "ServiceCheck_monitorId_at_idx" ON "ServiceCheck"("monitorId", "at");

-- CreateIndex
CREATE INDEX "ServiceCheck_at_idx" ON "ServiceCheck"("at");

-- AddForeignKey
ALTER TABLE "HostAlert" ADD CONSTRAINT "HostAlert_monitorId_fkey" FOREIGN KEY ("monitorId") REFERENCES "ServiceMonitor"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "ServiceCheck" ADD CONSTRAINT "ServiceCheck_monitorId_fkey" FOREIGN KEY ("monitorId") REFERENCES "ServiceMonitor"("id") ON DELETE CASCADE ON UPDATE CASCADE;


ALTER TABLE "HostAlert" DROP CONSTRAINT "alert_one_source",
    ADD CONSTRAINT "alert_one_source" CHECK (num_nonnulls("agentId","sshId","monitorId")=1);
CREATE UNIQUE INDEX "monitor_active_alert" ON "HostAlert" ("monitorId",metric) WHERE "resolvedAt" IS NULL;
