BEGIN;

ALTER TABLE "Asset" ADD COLUMN "inventoryExcluded" BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE "ApiEndpoint" ADD COLUMN "observedPort" INTEGER NOT NULL DEFAULT 0;

DROP INDEX "ApiEndpoint_assetId_method_normalizedPath_key";
CREATE UNIQUE INDEX "ApiEndpoint_assetId_method_normalizedPath_observedPort_key"
    ON "ApiEndpoint"("assetId", "method", "normalizedPath", "observedPort");

CREATE FUNCTION pg_temp.ocula_asset_host(value TEXT) RETURNS TABLE (canonical TEXT, port INTEGER)
LANGUAGE plpgsql AS $$
DECLARE
    candidate TEXT := lower(regexp_replace(value, '^[[:space:]]+|[[:space:]]+$', '', 'g'));
    bracketed BOOLEAN := candidate LIKE '[%';
    fields TEXT[];
    address INET;
    octets TEXT[];
BEGIN
    IF bracketed THEN
        fields := regexp_match(candidate, '^\[([^\]]+)\](:([0-9]{1,5}))?$');
    ELSIF candidate ~ '^[^:]+(:[0-9]{1,5})?$' THEN
        fields := regexp_match(candidate, '^([^:]+)(:([0-9]{1,5}))?$');
    ELSE
        fields := ARRAY[candidate];
    END IF;
    IF fields IS NULL OR fields[3]::INTEGER NOT BETWEEN 1 AND 65535 THEN
        RETURN;
    END IF;
    port := COALESCE(fields[3]::INTEGER, 0);
    candidate := regexp_replace(fields[1], '\.$', '');

    IF candidate ~ '^[0-9]+(\.[0-9]+){3}$' OR candidate LIKE '%:%' THEN
        IF candidate !~ '^[0-9a-f:.]+$' OR candidate ~ '(^|[:.])0[0-9]+(\.|$)' AND candidate LIKE '%.%' THEN RETURN; END IF;
        BEGIN
            address := candidate::INET;
        EXCEPTION WHEN invalid_text_representation THEN
            RETURN;
        END;
        IF family(address) = 6 THEN
            IF address <<= '::ffff:0:0/96'::INET THEN
                address := replace(host(address), '::ffff:', '')::INET;
            ELSIF address IN ('::'::INET, '::1'::INET) THEN
                RETURN;
            ELSE
                candidate := host(address);
                octets := regexp_match(candidate, '([0-9]+)\.([0-9]+)\.([0-9]+)\.([0-9]+)$');
                IF octets IS NOT NULL THEN
                    candidate := regexp_replace(candidate, '[0-9.]+$',
                        to_hex(octets[1]::INTEGER * 256 + octets[2]::INTEGER) || ':' ||
                        to_hex(octets[3]::INTEGER * 256 + octets[4]::INTEGER));
                END IF;
                canonical := '[' || candidate || ']';
                RETURN NEXT;
                RETURN;
            END IF;
        ELSIF bracketed THEN
            RETURN;
        END IF;
        IF address <<= '127.0.0.0/8'::INET OR address = '0.0.0.0'::INET THEN RETURN; END IF;
        canonical := host(address);
        RETURN NEXT;
        RETURN;
    END IF;

    IF bracketed OR length(candidate) > 253 OR candidate ~ '\.[0-9]+$'
        OR candidate LIKE '%.localhost'
        OR candidate !~ '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$' THEN
        RETURN;
    END IF;
    canonical := candidate;
    RETURN NEXT;
END;
$$;

-- Historical local hosts and exact duplicate interfaces keep their records for audit.
CREATE TEMP TABLE asset_identities ON COMMIT DROP AS
SELECT a.id, a.host, p.canonical, p.port,
    first_value(a.id) OVER (
        PARTITION BY p.canonical
        ORDER BY (a.host = p.canonical) DESC, (a.status = 'registered') DESC, a.id
    ) AS survivor
FROM "Asset" a LEFT JOIN LATERAL pg_temp.ocula_asset_host(a.host) p ON true;

UPDATE "ApiEndpoint" e SET "observedPort" = i.port
FROM asset_identities i
WHERE e."assetId" = i.id AND i.port > 0;

CREATE TEMP TABLE moved_endpoints ON COMMIT DROP AS
SELECT id, "assetId", survivor FROM (
    SELECT e.id, e."assetId", i.survivor,
        row_number() OVER (
            PARTITION BY i.survivor, e.method, e."normalizedPath", e."observedPort"
            ORDER BY (e."assetId" = i.survivor) DESC, e."firstSeenAt", e.id
        ) AS rank
    FROM "ApiEndpoint" e JOIN asset_identities i ON e."assetId" = i.id
    WHERE i.canonical IS NOT NULL
) ranked WHERE rank = 1 AND "assetId" <> survivor;

UPDATE "ApiEndpoint" e SET "assetId" = m.survivor
FROM moved_endpoints m WHERE e.id = m.id;

UPDATE "RiskFact" f SET "assetId" = m.survivor
FROM moved_endpoints m WHERE f."endpointId" = m.id AND f."assetId" = m."assetId";

UPDATE "IngestWhitelist" w SET "assetId" = m.survivor
FROM moved_endpoints m WHERE w."endpointId" = m.id AND w."assetId" = m."assetId";

UPDATE "GraphEdge" g SET "fromId" = m.survivor
FROM moved_endpoints m WHERE g."fromType" = 'asset' AND g."fromId" = m."assetId"
    AND g.relation = 'EXPOSES' AND g."toType" = 'endpoint' AND g."toId" = m.id;

WITH seen AS (
    SELECT i.survivor, MIN(a."firstSeenAt") AS first_seen, MAX(a."lastSeenAt") AS last_seen
    FROM asset_identities i JOIN "Asset" a ON i.id = a.id
    WHERE i.canonical IS NOT NULL GROUP BY i.survivor
)
UPDATE "Asset" a
SET host = CASE WHEN i.canonical IS NOT NULL AND i.id = i.survivor THEN i.canonical ELSE a.host END,
    "inventoryExcluded" = i.canonical IS NULL OR i.id <> i.survivor,
    "scanAuthorized" = a."scanAuthorized" AND a.host IS NOT DISTINCT FROM i.canonical,
    "firstSeenAt" = COALESCE(seen.first_seen, a."firstSeenAt"),
    "lastSeenAt" = COALESCE(seen.last_seen, a."lastSeenAt")
FROM asset_identities i LEFT JOIN seen ON seen.survivor = i.id
WHERE a.id = i.id;

COMMIT;
