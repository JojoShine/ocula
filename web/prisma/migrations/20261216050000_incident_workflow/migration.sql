-- AlterTable
ALTER TABLE "Incident" ADD COLUMN     "assignee" TEXT,
ADD COLUMN     "closedAt" TIMESTAMP(3),
ADD COLUMN     "dueAt" TIMESTAMP(3),
ADD COLUMN     "escalatedAt" TIMESTAMP(3),
ADD COLUMN     "falsePositive" BOOLEAN NOT NULL DEFAULT false,
ADD COLUMN     "recovery" TEXT,
ADD COLUMN     "revision" INTEGER NOT NULL DEFAULT 0,
ADD COLUMN     "ruleFeedback" TEXT,
ADD COLUMN     "stage" TEXT NOT NULL DEFAULT 'pending',
ADD COLUMN     "verifiedAt" TIMESTAMP(3),
ADD COLUMN     "watchAt" TIMESTAMP(3);

-- CreateTable
CREATE TABLE "IncidentMember" (
    "id" TEXT NOT NULL,
    "username" TEXT NOT NULL,
    "passwordHash" TEXT NOT NULL,
    "role" TEXT NOT NULL,
    "businessIds" TEXT[],
    "enabled" BOOLEAN NOT NULL DEFAULT true,
    "revision" INTEGER NOT NULL DEFAULT 0,

    CONSTRAINT "IncidentMember_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "IncidentActivity" (
    "id" TEXT NOT NULL,
    "incidentId" TEXT NOT NULL,
    "at" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "actor" TEXT NOT NULL,
    "action" TEXT NOT NULL,
    "body" TEXT NOT NULL,
    "recipients" TEXT[],
    "readBy" TEXT[] DEFAULT ARRAY[]::TEXT[],
    "delivery" TEXT,
    "attempts" INTEGER NOT NULL DEFAULT 0,
    "nextTry" TIMESTAMP(3),

    CONSTRAINT "IncidentActivity_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE UNIQUE INDEX "IncidentMember_username_key" ON "IncidentMember"("username");

-- CreateIndex
CREATE INDEX "IncidentActivity_incidentId_at_idx" ON "IncidentActivity"("incidentId", "at");

-- CreateIndex
CREATE INDEX "IncidentActivity_nextTry_idx" ON "IncidentActivity"("nextTry");

-- CreateIndex
CREATE INDEX "IncidentActivity_recipients_idx" ON "IncidentActivity" USING GIN ("recipients");

-- CreateIndex
CREATE INDEX "Incident_stage_dueAt_idx" ON "Incident"("stage", "dueAt");

-- AddForeignKey
ALTER TABLE "IncidentActivity" ADD CONSTRAINT "IncidentActivity_incidentId_fkey" FOREIGN KEY ("incidentId") REFERENCES "Incident"("id") ON DELETE CASCADE ON UPDATE CASCADE;
