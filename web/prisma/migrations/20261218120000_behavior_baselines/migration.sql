-- CreateTable
CREATE TABLE "BaselineObject" (
    "id" TEXT NOT NULL,
    "kind" TEXT NOT NULL,
    "agentId" TEXT NOT NULL,
    "subject" TEXT NOT NULL,
    "label" TEXT NOT NULL,
    "cohort" TEXT NOT NULL,
    "businessId" TEXT,
    "zone" TEXT NOT NULL,
    "latest" TIMESTAMP(3) NOT NULL,
    "control" JSONB NOT NULL DEFAULT '{}',
    "revision" INTEGER NOT NULL DEFAULT 0,

    CONSTRAINT "BaselineObject_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "BaselineSample" (
    "objectId" TEXT NOT NULL,
    "at" TIMESTAMP(3) NOT NULL,
    "period" TEXT NOT NULL,
    "values" JSONB NOT NULL,
    "features" TEXT[],
    "reference" JSONB NOT NULL,
    "reasons" TEXT[],
    "blockers" TEXT[],
    "decision" TEXT NOT NULL,
    "priority" INTEGER NOT NULL,
    "revision" INTEGER NOT NULL DEFAULT 0,
    "incidentId" TEXT,

    CONSTRAINT "BaselineSample_pkey" PRIMARY KEY ("objectId","at")
);

-- CreateIndex
CREATE INDEX "BaselineObject_kind_agentId_latest_idx" ON "BaselineObject"("kind", "agentId", "latest");

-- CreateIndex
CREATE INDEX "BaselineObject_agentId_subject_kind_idx" ON "BaselineObject"("agentId", "subject", "kind");

-- CreateIndex
CREATE INDEX "BaselineSample_decision_at_idx" ON "BaselineSample"("decision", "at");

-- CreateIndex
CREATE INDEX "BaselineSample_at_idx" ON "BaselineSample"("at");

-- AddForeignKey
ALTER TABLE "BaselineSample" ADD CONSTRAINT "BaselineSample_objectId_fkey" FOREIGN KEY ("objectId") REFERENCES "BaselineObject"("id") ON DELETE CASCADE ON UPDATE CASCADE;

