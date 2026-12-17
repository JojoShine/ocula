CREATE TABLE "ApiRouteMap" (
  "assetId" TEXT PRIMARY KEY REFERENCES "Asset"(id) ON DELETE CASCADE ON UPDATE CASCADE,
  entries TEXT[] NOT NULL,
  nodes JSONB NOT NULL,
  "includeUnknown" BOOLEAN NOT NULL DEFAULT false,
  revision TEXT NOT NULL
);

-- Keep physical IDs and all foreign keys intact. Only administrator-selected ports share a namespace.
CREATE VIEW "ApiMember" AS
SELECT e.id, e."assetId", e.method, e."normalizedPath", e."observedPort",
  CASE WHEN m."assetId" IS NOT NULL AND (
    EXISTS (SELECT FROM jsonb_array_elements(m.nodes) n WHERE (n->>'port')::int=e."observedPort")
    OR EXISTS (SELECT FROM unnest(m.entries) p WHERE split_part(p,':',2)::int=e."observedPort")
    OR (e."observedPort"=0 AND m."includeUnknown" AND
      (SELECT bool_and(EXISTS (SELECT FROM jsonb_array_elements(m.nodes) n WHERE n->>'agentId'=v."agentId"))
       FROM "ApiVisit" v WHERE v."endpointId"=e.id))
  ) THEN -1 ELSE e."observedPort" END AS scope
FROM "ApiEndpoint" e LEFT JOIN "ApiRouteMap" m ON m."assetId"=e."assetId"
WHERE e."resourceKind"='api';

CREATE VIEW "ApiIdentity" AS
SELECT x.*, min(id) OVER (PARTITION BY "assetId",method,"normalizedPath",scope) AS "logicalId"
FROM "ApiMember" x;
