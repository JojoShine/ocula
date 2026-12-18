SET lock_timeout = '4s';
ALTER TABLE "ApiVisit" ADD COLUMN "learningIssue" TEXT;
CREATE TABLE "BaselineRecheck" (
  "agentId" TEXT NOT NULL,
  "at" TIMESTAMP(3) NOT NULL,
  "scope" TEXT NOT NULL,
  PRIMARY KEY ("at","agentId","scope")
);
