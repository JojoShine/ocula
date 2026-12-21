BEGIN;
SET LOCAL lock_timeout = '4s';
ALTER TABLE "ExternalAlert" ADD COLUMN "probeKey" TEXT, ADD COLUMN "probeVisitId" TEXT, ADD COLUMN "probeSignal" INTEGER;
CREATE TABLE "ProbeMute" (
  "key" TEXT PRIMARY KEY,
  "until" TIMESTAMP(3) NOT NULL
);
COMMIT;
