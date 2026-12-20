-- CreateTable
CREATE TABLE "AlertMailConfig" (
    "id" INTEGER NOT NULL DEFAULT 1,
    "enabled" BOOLEAN NOT NULL DEFAULT false,
    "hosts" BOOLEAN NOT NULL DEFAULT true,
    "risks" BOOLEAN NOT NULL DEFAULT true,
    "recipients" TEXT[] DEFAULT ARRAY[]::TEXT[],
    "revision" INTEGER NOT NULL DEFAULT 1,

    CONSTRAINT "AlertMailConfig_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "AlertMailDelivery" (
    "id" SERIAL NOT NULL,
    "revision" INTEGER NOT NULL,
    "slot" INTEGER NOT NULL,
    "kind" TEXT NOT NULL,
    "sourceId" TEXT NOT NULL,
    "cycle" INTEGER NOT NULL DEFAULT 0,
    "delivery" TEXT NOT NULL DEFAULT 'pending',
    "attempts" INTEGER NOT NULL DEFAULT 0,
    "nextTry" TIMESTAMP(3) DEFAULT CURRENT_TIMESTAMP,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "AlertMailDelivery_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE INDEX "AlertMailDelivery_nextTry_idx" ON "AlertMailDelivery"("nextTry");

-- CreateIndex
CREATE UNIQUE INDEX "AlertMailDelivery_kind_sourceId_cycle_slot_key" ON "AlertMailDelivery"("kind", "sourceId", "cycle", "slot");

INSERT INTO "AlertMailConfig" DEFAULT VALUES;

-- Record transitions in the source transaction. Only the settings row holds addresses.
CREATE FUNCTION enqueue_alert_mail() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
  event_kind text;
  event_cycle integer := 0;
BEGIN
  IF TG_TABLE_NAME = 'RiskFact' THEN
    IF NEW.status NOT IN ('open','confirmed','reopened') OR NEW."excludedAt" IS NOT NULL THEN RETURN NULL; END IF;
    IF TG_OP = 'UPDATE' AND NEW."reopenCount" = OLD."reopenCount"
      AND OLD.status IN ('open','confirmed','reopened') THEN RETURN NULL; END IF;
    event_kind := 'risk';
    event_cycle := NEW."reopenCount";
  ELSE
    IF NEW."monitorId" IS NOT NULL THEN RETURN NULL; END IF;
    IF TG_OP = 'INSERT' THEN
      IF NEW."resolvedAt" IS NOT NULL THEN RETURN NULL; END IF;
      event_kind := 'host';
    ELSE
      IF OLD."resolvedAt" IS NOT NULL OR NEW."resolvedAt" IS NULL THEN RETURN NULL; END IF;
      event_kind := 'recovery';
    END IF;
  END IF;

  INSERT INTO "AlertMailDelivery" (revision,slot,kind,"sourceId",cycle)
  SELECT c.revision,n,event_kind,NEW.id,event_cycle
  FROM "AlertMailConfig" c CROSS JOIN LATERAL generate_subscripts(c.recipients,1) n
  WHERE c.id=1 AND c.enabled AND (CASE WHEN event_kind='risk' THEN c.risks ELSE c.hosts END)
    AND (event_kind <> 'recovery' OR EXISTS (
      SELECT FROM "AlertMailDelivery" d WHERE d.kind='host' AND d."sourceId"=NEW.id
        AND d.revision=c.revision AND d.slot=n))
  ON CONFLICT DO NOTHING;
  RETURN NULL;
END $$;

CREATE TRIGGER host_mail_transition AFTER INSERT OR UPDATE OF "resolvedAt" ON "HostAlert"
FOR EACH ROW EXECUTE FUNCTION enqueue_alert_mail();
CREATE TRIGGER risk_mail_transition AFTER INSERT OR UPDATE OF status,"reopenCount" ON "RiskFact"
FOR EACH ROW EXECUTE FUNCTION enqueue_alert_mail();
