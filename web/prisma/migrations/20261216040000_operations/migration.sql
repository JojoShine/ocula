-- CreateTable
CREATE TABLE "BusinessChange" (
    "id" TEXT NOT NULL,
    "businessId" TEXT NOT NULL,
    "at" TIMESTAMP(3) NOT NULL,
    "kind" TEXT NOT NULL,
    "version" TEXT NOT NULL,
    "summary" TEXT NOT NULL,
    "source" TEXT NOT NULL,

    CONSTRAINT "BusinessChange_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "BusinessCall" (
    "id" TEXT NOT NULL,
    "businessId" TEXT NOT NULL,
    "callerId" TEXT NOT NULL,
    "at" TIMESTAMP(3) NOT NULL,
    "version" TEXT NOT NULL,
    "requests" INTEGER NOT NULL,
    "failures" INTEGER NOT NULL,
    "monitorIds" TEXT[],
    "source" TEXT NOT NULL,

    CONSTRAINT "BusinessCall_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE UNIQUE INDEX "BusinessChange_businessId_at_kind_version_key" ON "BusinessChange"("businessId", "at", "kind", "version");

-- CreateIndex
CREATE INDEX "BusinessCall_callerId_at_idx" ON "BusinessCall"("callerId", "at");

-- CreateIndex
CREATE INDEX "BusinessCall_at_idx" ON "BusinessCall"("at");

-- CreateIndex
CREATE UNIQUE INDEX "BusinessCall_businessId_at_callerId_version_key" ON "BusinessCall"("businessId", "at", "callerId", "version");

-- AddForeignKey
ALTER TABLE "BusinessChange" ADD CONSTRAINT "BusinessChange_businessId_fkey" FOREIGN KEY ("businessId") REFERENCES "BusinessSystem"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "BusinessCall" ADD CONSTRAINT "BusinessCall_businessId_fkey" FOREIGN KEY ("businessId") REFERENCES "BusinessSystem"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "BusinessCall" ADD CONSTRAINT "BusinessCall_callerId_fkey" FOREIGN KEY ("callerId") REFERENCES "BusinessSystem"("id") ON DELETE CASCADE ON UPDATE CASCADE;
