#!/bin/sh
set -e

echo "[ocula] Running Prisma database migrations..."
attempt=1
max_attempts=5
until npx prisma migrate deploy; do
  if [ "$attempt" -ge "$max_attempts" ]; then
    echo "[ocula] Prisma migrate deploy failed after ${max_attempts} attempts." >&2
    exit 1
  fi
  echo "[ocula] Migration attempt ${attempt}/${max_attempts} failed, retrying in 2s..."
  attempt=$((attempt + 1))
  sleep 2
done

echo "[ocula] Seeding builtin risk rules (idempotent)..."
pnpm db:seed

echo "[ocula] Starting Ocula web server on 0.0.0.0:${PORT:-3200}..."
exec pnpm start -H 0.0.0.0 -p "${PORT:-3200}"
