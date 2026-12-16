-- Shared by all collectors. The revision and rule change commit or roll back together.
CREATE TABLE "RuleRevision" (
  "id" INTEGER PRIMARY KEY CHECK ("id" = 1),
  "revision" BIGINT NOT NULL DEFAULT 0
);
INSERT INTO "RuleRevision" ("id") VALUES (1);

CREATE FUNCTION bump_rule_revision() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  UPDATE "RuleRevision" SET "revision" = "revision" + 1 WHERE "id" = 1;
  RETURN NULL;
END;
$$;
CREATE TRIGGER risk_rule_changed
AFTER INSERT OR UPDATE OR DELETE OR TRUNCATE ON "RiskRule"
FOR EACH STATEMENT EXECUTE FUNCTION bump_rule_revision();
