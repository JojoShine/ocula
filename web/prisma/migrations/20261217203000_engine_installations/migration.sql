CREATE TABLE "EngineInstallation" (
  "id" TEXT NOT NULL PRIMARY KEY,
  "host" TEXT NOT NULL,
  "port" INTEGER NOT NULL,
  "fingerprint" TEXT NOT NULL,
  "engine" TEXT NOT NULL,
  "provider" TEXT NOT NULL,
  "tokenHash" TEXT,
  "lastPushAt" TIMESTAMP(3),
  "snapshot" JSONB NOT NULL,
  "checkedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE UNIQUE INDEX "EngineInstallation_tokenHash_key" ON "EngineInstallation"("tokenHash");
CREATE UNIQUE INDEX "EngineInstallation_host_port_engine_key" ON "EngineInstallation"("host","port","engine");
