#!/bin/sh
set -eu

if [ "$#" -ne 1 ]; then
  printf 'Usage: %s <host>\n' "$0" >&2
  exit 2
fi

exec /usr/bin/docker exec -i ocula-postgres sh -c \
  'exec psql -X -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" "$@"' \
  sh -v "evidence_host=$1" <<'SQL'
SET lock_timeout = '3s';
SET statement_timeout = '20s';

DELETE FROM "EvidenceVault" AS vault
USING "FactEvidence" AS evidence, "RiskFact" AS fact, "Asset" AS asset
WHERE vault."evidenceId" = evidence.id
  AND evidence."factId" = fact.id
  AND fact."assetId" = asset.id
  AND rtrim(split_part(lower(asset.host), ':', 1), '.') = :'evidence_host'
  AND vault."expiresAt" <= (CURRENT_TIMESTAMP AT TIME ZONE 'UTC');
SQL
