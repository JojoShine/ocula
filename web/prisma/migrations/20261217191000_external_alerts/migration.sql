-- CreateTable
CREATE TABLE "AlertFeed" (
    "provider" TEXT NOT NULL,
    "tokenHash" TEXT,
    "revision" INTEGER NOT NULL DEFAULT 0,
    "lastPushAt" TIMESTAMP(3),

    CONSTRAINT "AlertFeed_pkey" PRIMARY KEY ("provider")
);

-- CreateTable
CREATE TABLE "ExternalAlert" (
    "id" TEXT NOT NULL,
    "provider" TEXT NOT NULL,
    "ruleKey" TEXT NOT NULL,
    "level" TEXT NOT NULL,
    "host" TEXT,
    "method" TEXT,
    "path" TEXT,
    "port" INTEGER,
    "httpStatus" INTEGER,
    "observedAt" TIMESTAMP(3),
    "receivedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "status" TEXT NOT NULL DEFAULT 'pending',
    "factId" TEXT,

    CONSTRAINT "ExternalAlert_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE UNIQUE INDEX "AlertFeed_tokenHash_key" ON "AlertFeed"("tokenHash");

-- CreateIndex
CREATE INDEX "ExternalAlert_status_receivedAt_idx" ON "ExternalAlert"("status", "receivedAt" DESC);

-- CreateIndex
CREATE INDEX "ExternalAlert_provider_receivedAt_idx" ON "ExternalAlert"("provider", "receivedAt" DESC);

-- CreateIndex
CREATE INDEX "ExternalAlert_factId_idx" ON "ExternalAlert"("factId");

-- AddForeignKey
ALTER TABLE "ExternalAlert" ADD CONSTRAINT "ExternalAlert_factId_fkey" FOREIGN KEY ("factId") REFERENCES "RiskFact"("id") ON DELETE SET NULL ON UPDATE CASCADE;

