BEGIN;
SET LOCAL lock_timeout = '3s';
ALTER TABLE "IncidentMember"
  ADD COLUMN "displayName" TEXT NOT NULL DEFAULT '',
  ADD COLUMN "accountType" TEXT NOT NULL DEFAULT 'collaborator',
  ADD COLUMN "allBusinesses" BOOLEAN NOT NULL DEFAULT false,
  ADD COLUMN "mustChangePassword" BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE "Incident" ADD COLUMN "assigneeMemberId" TEXT;
ALTER TABLE "BusinessSystem" ADD COLUMN "defaultAssigneeId" TEXT;
UPDATE "Incident" i SET "assigneeMemberId"=m.id FROM "IncidentMember" m
 WHERE i.assignee=m.username AND m.enabled AND i."businessId"=ANY(m."businessIds");
UPDATE "BusinessSystem" b SET "defaultAssigneeId"=m.id FROM "IncidentMember" m
 WHERE b.owner=m.username AND m.enabled AND b.id=ANY(m."businessIds");
CREATE INDEX "Incident_assigneeMemberId_stage_idx" ON "Incident"("assigneeMemberId","stage");
COMMIT;
