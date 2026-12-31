CREATE TABLE "VisitHop" (
    "visitId" TEXT NOT NULL REFERENCES "ApiVisit"("id") ON DELETE CASCADE ON UPDATE CASCADE,
    "source" TEXT NOT NULL,
    "at" TIMESTAMP(3) NOT NULL,
    "requestKey" TEXT,
    "traceKey" TEXT,
    "data" JSONB NOT NULL,
    PRIMARY KEY ("visitId","source")
);
CREATE INDEX "VisitHop_requestKey_at_idx" ON "VisitHop"("requestKey","at");
CREATE INDEX "VisitHop_traceKey_at_idx" ON "VisitHop"("traceKey","at");
CREATE INDEX "VisitHop_at_idx" ON "VisitHop"("at");
