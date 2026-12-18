SET lock_timeout = '3s';
ALTER TABLE "ApiVisit" ADD COLUMN "sensitiveTypes" TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[];
RESET lock_timeout;
