ALTER TABLE "ApiEndpoint"
  ADD COLUMN "resourceKind" TEXT NOT NULL DEFAULT 'api',
  ADD COLUMN "responseKind" TEXT;
