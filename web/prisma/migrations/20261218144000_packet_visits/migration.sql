-- Optional references. Visits and encrypted snapshots have independent retention.
ALTER TABLE "EndpointSample" ADD COLUMN "visitId" TEXT;
ALTER TABLE "FactEvidence" ADD COLUMN "visitId" TEXT;
-- Legacy packets have no shared request ID. Only recover unique, exact wire observations.
WITH matches AS (
  SELECT s.id, min(v.id) AS visit FROM "EndpointSample" s JOIN "ApiVisit" v
    ON v."endpointId"=s."endpointId" AND v."agentId"=s."agentId"
    AND v."occurredAt"=s."occurredAt" AND v."httpStatus"=s."httpStatus"
  WHERE s."expiresAt">now() AND s.ciphertext IS NOT NULL AND 'network'=ANY(v."observedBy")
  GROUP BY s.id HAVING count(*)=1
)
UPDATE "EndpointSample" s SET "visitId"=m.visit FROM matches m WHERE s.id=m.id AND s."visitId" IS NULL;
WITH matches AS (
  SELECT e.id, min(v.id) AS visit FROM "EvidenceVault" b JOIN "FactEvidence" e ON e.id=b."evidenceId"
    JOIN "RiskFact" f ON f.id=e."factId" JOIN "ApiVisit" v ON v."endpointId"=f."endpointId"
    AND v."agentId"=e."agentId" AND v."occurredAt"=e."occurredAt" AND v."httpStatus"=e."httpStatus"
  WHERE (b."expiresAt" IS NULL OR b."expiresAt">now()) AND e."maskedRequestJson"->>'packetSnapshot'='true'
    AND 'network'=ANY(v."observedBy") AND e."excludedAt" IS NULL
  GROUP BY e.id HAVING count(*)=1
)
UPDATE "FactEvidence" e SET "visitId"=m.visit FROM matches m WHERE e.id=m.id AND e."visitId" IS NULL;
CREATE INDEX "EndpointSample_visitId_idx" ON "EndpointSample"("visitId");
CREATE INDEX "FactEvidence_visitId_idx" ON "FactEvidence"("visitId");
