-- CreateTable
CREATE TABLE "HostSample" (
    "id" BIGSERIAL NOT NULL,
    "agentId" TEXT,
    "sshId" TEXT,
    "at" TIMESTAMP(3) NOT NULL,
    "cpu" DOUBLE PRECISION,
    "memory" DOUBLE PRECISION,
    "disk" DOUBLE PRECISION,
    "load1" DOUBLE PRECISION,
    "rxBps" DOUBLE PRECISION,
    "txBps" DOUBLE PRECISION,
    "readBps" DOUBLE PRECISION,
    "writeBps" DOUBLE PRECISION,
    "tcp" DOUBLE PRECISION,
    "retransPerSec" DOUBLE PRECISION,

    CONSTRAINT "HostSample_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "HostAlert" (
    "id" TEXT NOT NULL,
    "agentId" TEXT,
    "sshId" TEXT,
    "metric" TEXT NOT NULL,
    "threshold" DOUBLE PRECISION NOT NULL,
    "value" DOUBLE PRECISION,
    "openedAt" TIMESTAMP(3) NOT NULL,
    "lastSeenAt" TIMESTAMP(3) NOT NULL,
    "ackAt" TIMESTAMP(3),
    "ackBy" TEXT,
    "resolvedAt" TIMESTAMP(3),

    CONSTRAINT "HostAlert_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "HostThreshold" (
    "id" INTEGER NOT NULL DEFAULT 1,
    "cpu" INTEGER NOT NULL,
    "memory" INTEGER NOT NULL,
    "disk" INTEGER NOT NULL,

    CONSTRAINT "HostThreshold_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE INDEX "HostSample_at_idx" ON "HostSample"("at");

-- CreateIndex
CREATE UNIQUE INDEX "HostSample_agentId_at_key" ON "HostSample"("agentId", "at");

-- CreateIndex
CREATE UNIQUE INDEX "HostSample_sshId_at_key" ON "HostSample"("sshId", "at");

-- CreateIndex
CREATE INDEX "HostAlert_resolvedAt_lastSeenAt_idx" ON "HostAlert"("resolvedAt", "lastSeenAt");

-- AddForeignKey
ALTER TABLE "HostSample" ADD CONSTRAINT "HostSample_agentId_fkey" FOREIGN KEY ("agentId") REFERENCES "AgentNode"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "HostSample" ADD CONSTRAINT "HostSample_sshId_fkey" FOREIGN KEY ("sshId") REFERENCES "SshDevice"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "HostAlert" ADD CONSTRAINT "HostAlert_agentId_fkey" FOREIGN KEY ("agentId") REFERENCES "AgentNode"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "HostAlert" ADD CONSTRAINT "HostAlert_sshId_fkey" FOREIGN KEY ("sshId") REFERENCES "SshDevice"("id") ON DELETE CASCADE ON UPDATE CASCADE;


ALTER TABLE "HostSample" ADD CONSTRAINT "sample_one_source" CHECK (num_nonnulls("agentId", "sshId") = 1);
ALTER TABLE "HostAlert" ADD CONSTRAINT "alert_one_source" CHECK (num_nonnulls("agentId", "sshId") = 1);
CREATE UNIQUE INDEX "agent_active_alert" ON "HostAlert" ("agentId", metric) WHERE "resolvedAt" IS NULL;
CREATE UNIQUE INDEX "ssh_active_alert" ON "HostAlert" ("sshId", metric) WHERE "resolvedAt" IS NULL;
