-- CreateTable
CREATE TABLE "IntelSource" (
    "id" TEXT NOT NULL,
    "enabled" BOOLEAN NOT NULL DEFAULT true,
    "checkedAt" TIMESTAMP(3),
    "successAt" TIMESTAMP(3),
    "version" TEXT,
    "prior" TEXT,
    "count" INTEGER NOT NULL DEFAULT 0,
    "failures" INTEGER NOT NULL DEFAULT 0,
    "error" TEXT,
    "sealed" TEXT,
    "lease" TIMESTAMP(3),

    CONSTRAINT "IntelSource_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "IntelIndicator" (
    "feed" TEXT NOT NULL,
    "version" TEXT NOT NULL,
    "kind" TEXT NOT NULL,
    "value" TEXT NOT NULL,
    "label" TEXT NOT NULL,
    "seen" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "IntelIndicator_pkey" PRIMARY KEY ("feed","version","kind","value")
);

-- CreateTable
CREATE TABLE "IntelScan" (
    "agentId" TEXT NOT NULL,
    "at" TIMESTAMP(3) NOT NULL,
    "sample" JSONB NOT NULL,

    CONSTRAINT "IntelScan_pkey" PRIMARY KEY ("agentId")
);

-- CreateIndex
CREATE INDEX "IntelIndicator_kind_value_idx" ON "IntelIndicator"("kind", "value");

