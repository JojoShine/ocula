-- CreateTable
CREATE TABLE "Incident" (
    "id" TEXT NOT NULL,
    "businessId" TEXT NOT NULL,
    "businessName" TEXT NOT NULL,
    "owner" TEXT NOT NULL,
    "importance" TEXT NOT NULL,
    "openedAt" TIMESTAMP(3) NOT NULL,
    "lastSeenAt" TIMESTAMP(3) NOT NULL,
    "endedAt" TIMESTAMP(3),
    "previousId" TEXT,

    CONSTRAINT "Incident_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "IncidentSignal" (
    "id" TEXT NOT NULL,
    "incidentId" TEXT NOT NULL,
    "kind" TEXT NOT NULL,
    "sourceId" TEXT NOT NULL,
    "fingerprint" TEXT NOT NULL,
    "reopenCount" INTEGER,
    "title" TEXT NOT NULL,
    "detail" TEXT NOT NULL,
    "severity" TEXT NOT NULL,
    "resource" TEXT,
    "endpoints" TEXT[],
    "requests" INTEGER,
    "known" INTEGER,
    "failures" INTEGER,
    "observedAt" TIMESTAMP(3) NOT NULL,
    "openedAt" TIMESTAMP(3) NOT NULL,
    "lastSeenAt" TIMESTAMP(3) NOT NULL,
    "endedAt" TIMESTAMP(3),
    "uncertain" BOOLEAN NOT NULL DEFAULT false,

    CONSTRAINT "IncidentSignal_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE INDEX "Incident_businessId_endedAt_openedAt_idx" ON "Incident"("businessId", "endedAt", "openedAt");

-- CreateIndex
CREATE INDEX "Incident_endedAt_lastSeenAt_idx" ON "Incident"("endedAt", "lastSeenAt");

-- CreateIndex
CREATE INDEX "IncidentSignal_incidentId_endedAt_idx" ON "IncidentSignal"("incidentId", "endedAt");

-- CreateIndex
CREATE INDEX "IncidentSignal_fingerprint_endedAt_idx" ON "IncidentSignal"("fingerprint", "endedAt");

-- CreateIndex
CREATE INDEX "IncidentSignal_sourceId_idx" ON "IncidentSignal"("sourceId");

-- AddForeignKey
ALTER TABLE "IncidentSignal" ADD CONSTRAINT "IncidentSignal_incidentId_fkey" FOREIGN KEY ("incidentId") REFERENCES "Incident"("id") ON DELETE CASCADE ON UPDATE CASCADE;
