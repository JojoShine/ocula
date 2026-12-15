BEGIN ISOLATION LEVEL REPEATABLE READ;

-- The reviewed Java examples compare and strip PEM labels. Archive only those
-- snapshots, leaving the endpoint and rule available for future findings.
CREATE TEMP TABLE reviewed_pem_facts ON COMMIT DROP AS
SELECT f.id, f."endpointId", f."occurrenceCount", max(ev."occurredAt") AS last_hit
FROM "RiskFact" f
JOIN "RiskRule" r ON r.id = f."ruleId"
JOIN "Asset" a ON a.id = f."assetId"
JOIN "ApiEndpoint" ep ON ep.id = f."endpointId"
JOIN "FactEvidence" ev ON ev."factId" = f.id AND ev."excludedAt" IS NULL
WHERE a.host = 'tbtparent.me' AND ep.method = 'GET' AND ep."observedPort" = 0
  AND ep."normalizedPath" IN (
    '/task-sprite/public/deliveries/{id}/items/{uuid}/preview',
    '/task-sprite/public/deliveries/{id}/items/{uuid}/original',
    '/task-sprite/library/artifacts/{uuid}/versions/{uuid}/preview'
  )
  AND f.source = 'passive_traffic' AND f.status = 'open' AND f."excludedAt" IS NULL
  AND r.code IN ('SECRET_KEY_RESPONSE_LEAK', 'UNAUTH_SENSITIVE_PLAINTEXT', 'SHADOW_API_SENSITIVE_FLOW')
GROUP BY f.id
HAVING count(*) = f."occurrenceCount" AND bool_and(
  ev."httpStatus" = 200 AND ev."matchedCount" = 2
  AND ev."matchedDataTypes" = ARRAY['private_key']::text[]
  AND ev."matchedPaths" IN (ARRAY['$raw']::text[], ARRAY['$.content']::text[])
  AND ev.id IN (
    'cmxof9mdj3c2rmu3kzpa9gitk', 'cmxof9me73c2zmu3kb0q079vh', 'cmxof9mes3c37mu3k7qmlgcrd',
    'cmxn17jg028dgmu3kh3zvacfa', 'cmxn2ce2h29kamu3kendgvs5a', 'cmxn2gxnb29rnmu3k8d3a9zsu',
    'cmxn2jxnj29tsmu3kxq45eymo', 'cmxn2lv5s29x5mu3keh78afgp', 'cmxn2m4ct29xwmu3kv3r90ggn',
    'cmxn2m4ee29ydmu3kmotfblp5', 'cmxn2mpys29z4mu3kz18c1dil', 'cmxn17jh028domu3k88ice5wa',
    'cmxn2ce3829kgmu3ksspyd1xw', 'cmxn2gxnt29rtmu3ka9cylvee', 'cmxn2jxo229tymu3k3zbvi1yq',
    'cmxn2lv6k29xbmu3kq8w0m3xe', 'cmxn2m4d929y2mu3kzeld6riw', 'cmxn2m4f029yjmu3kmg74ean1',
    'cmxn2mpz729zamu3k02gy5448', 'cmxn2k5dm29unmu3ky3j0o0gs', 'cmxn2n5fg2a0tmu3k3ey9i7oa',
    'cmxn5wlsw2c62mu3kvtxtnkgj', 'cmxn9qt492f5vmu3ka736817o', 'cmxof1iq33bpwmu3ky5jsqc3s',
    'cmxof9a1k3c0xmu3kagrscrqu', 'cmxn2k5e329uvmu3k8hq3mjyx', 'cmxn2n5fx2a0zmu3k8njx5gr4',
    'cmxn5wlth2c68mu3kahdsrfhi', 'cmxn9qt4z2f61mu3kojek7jxm', 'cmxof1iqu3bq2mu3kkdm74jir',
    'cmxof9a2r3c13mu3ktmt1cjx4', 'cmxn2k5el29v3mu3ktrin1s6f', 'cmxn2n5gf2a15mu3kqxodv2ap',
    'cmxn5wlu02c6emu3k2131955a', 'cmxn9qt5p2f67mu3kiatjgb0s', 'cmxof1irc3bq8mu3kj4o1ptcq',
    'cmxof9a3x3c19mu3kykstic8n'
  )
);

UPDATE "FactEvidence" ev SET "excludedAt" = now()
FROM reviewed_pem_facts f
WHERE ev."factId" = f.id AND ev."excludedAt" IS NULL;

UPDATE "RiskFact" f SET "occurrenceCount" = 0, "maxAffectedRecords" = 0
FROM reviewed_pem_facts reviewed WHERE reviewed.id = f.id;

WITH removed AS (
  DELETE FROM "SensitiveField" sf USING reviewed_pem_facts f
  WHERE sf."endpointId" = f."endpointId" AND sf.direction = 'response_body'
    AND sf."dataType" = 'private_key' AND sf."jsonPath" IN ('$raw', '$.content')
    AND sf."hitCount" = f."occurrenceCount" AND sf."lastSeenAt" = f.last_hit
    AND sf.id IN ('cmxn17jfm28dbmu3k52g7vlr9', 'cmxn2k5dd29uimu3k50k3azgl', 'cmxof9md83c2mmu3kkbus86ve')
  RETURNING sf.id
)
DELETE FROM "GraphEdge" edge USING removed
WHERE edge."toType" = 'sensitive_field' AND edge."toId" = removed.id;

COMMIT;
