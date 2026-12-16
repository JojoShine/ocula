-- AlterTable
ALTER TABLE "IncidentMember" ADD COLUMN     "email" TEXT;

-- CreateTable
CREATE TABLE "IncidentEmail" (
    "activityId" TEXT NOT NULL,
    "recipient" TEXT NOT NULL,
    "delivery" TEXT NOT NULL DEFAULT 'pending',
    "attempts" INTEGER NOT NULL DEFAULT 0,
    "nextTry" TIMESTAMP(3),

    CONSTRAINT "IncidentEmail_pkey" PRIMARY KEY ("activityId","recipient")
);

-- CreateIndex
CREATE INDEX "IncidentEmail_nextTry_idx" ON "IncidentEmail"("nextTry");

-- AddForeignKey
ALTER TABLE "IncidentEmail" ADD CONSTRAINT "IncidentEmail_activityId_fkey" FOREIGN KEY ("activityId") REFERENCES "IncidentActivity"("id") ON DELETE CASCADE ON UPDATE CASCADE;
