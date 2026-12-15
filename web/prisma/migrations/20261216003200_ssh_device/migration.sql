CREATE TABLE "SshDevice" (
    "id" TEXT NOT NULL,
    "name" TEXT NOT NULL,
    "host" TEXT NOT NULL,
    "port" INTEGER NOT NULL,
    "username" TEXT NOT NULL,
    "authType" TEXT NOT NULL,
    "fingerprint" TEXT NOT NULL,
    "iface" TEXT NOT NULL,
    "disk" TEXT NOT NULL,
    "sealed" TEXT NOT NULL,
    "paused" BOOLEAN NOT NULL DEFAULT false,
    "nextPollAt" TIMESTAMP(3) NOT NULL,
    "sampledAt" TIMESTAMP(3) NOT NULL,
    "lastError" TEXT,
    "snapshot" JSONB NOT NULL,
    "counters" JSONB NOT NULL,

    CONSTRAINT "SshDevice_pkey" PRIMARY KEY ("id")
);
CREATE INDEX "SshDevice_paused_nextPollAt_idx" ON "SshDevice"("paused", "nextPollAt");
CREATE UNIQUE INDEX "SshDevice_host_port_key" ON "SshDevice"("host", "port");
