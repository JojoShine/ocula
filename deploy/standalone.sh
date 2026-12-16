#!/usr/bin/env bash
set -euo pipefail
umask 077
state=/var/lib/postgresql/data
db=$state/db
logs=$state/logs
runtime=/run/ocula-ready
rm -f "$runtime"
exec 9<"$state"
flock -n 9 || { echo 'Ocula data volume is already in use' >&2; exit 1; }

if [[ ! -e $state/.ocula-v1 ]]; then
  if [[ -n $(ls -A "$state") ]]; then
    echo 'Expected a new empty Ocula volume. Existing files were left in place.' >&2
    exit 1
  fi
  chown root:root "$state"
  chmod 711 "$state"
  touch "$state/.ocula-v1"
fi
for key in admin-password session-secret vault-key; do
  if [[ ! -s $state/$key ]]; then
    [[ ! -e $db/PG_VERSION ]] || { echo "Missing persisted $key" >&2; exit 1; }
    openssl rand -hex 32 > "$state/$key.tmp"
    mv "$state/$key.tmp" "$state/$key"
  fi
done

# Peer authentication binds the application role to the ocula OS account.
# No TCP socket, database password or superuser access is needed by the Web app.
as_db() { su-exec postgres env -i PATH="$PATH" LANG=C.UTF-8 "$@"; }
if [[ ! -f $db/PG_VERSION ]]; then
  [[ ! -e $state/.initialized ]] || { echo 'Missing Ocula database' >&2; exit 1; }
  install -d -m 700 -o postgres -g postgres "$db"
  as_db initdb -D "$db" --encoding=UTF8 --locale=C --auth-local=peer --auth-host=scram-sha-256
fi
mkdir -p /run/postgresql
chown postgres:postgres /run/postgresql
chmod 755 /run/postgresql

pg='' web='' agent=''
stop_services() {
  trap - EXIT TERM INT
  rm -f "$runtime"
  local pid
  for pid in "$agent" "$web" "$pg"; do
    [[ -n $pid ]] || continue
    if [[ $pid == "$pg" ]]; then kill -INT "$pid" 2>/dev/null || true
    else kill -TERM "$pid" 2>/dev/null || true
    fi
    wait "$pid" 2>/dev/null || true
  done
}
trap 'stop_services' EXIT
trap 'exit 0' TERM INT

su-exec postgres env -i PATH="$PATH" LANG=C.UTF-8 postgres -D "$db" -h '' -k /run/postgresql &
pg=$!
for _ in {1..60}; do
  kill -0 "$pg"
  if as_db pg_isready -q -d postgres; then break; fi
  sleep 1
done
as_db pg_isready -q -d postgres
if [[ ! -e $state/.initialized ]]; then
  if [[ $(as_db psql -XAtd postgres -c "SELECT 1 FROM pg_roles WHERE rolname='ocula'") != 1 ]]; then
    as_db createuser ocula
  fi
  if [[ $(as_db psql -XAtd postgres -c "SELECT 1 FROM pg_database WHERE datname='ocula'") != 1 ]]; then
    as_db createdb -O ocula ocula
  fi
  touch "$state/.initialized"
fi

export DATABASE_URL='postgresql://ocula@localhost:5432/ocula?host=/run/postgresql&schema=public'
export OCULA_ADMIN_USERNAME=admin
export OCULA_ADMIN_PASSWORD OCULA_SESSION_SECRET OCULA_VAULT_KEY
OCULA_ADMIN_PASSWORD=$(<"$state/admin-password")
OCULA_SESSION_SECRET=$(<"$state/session-secret")
OCULA_VAULT_KEY=$(<"$state/vault-key")
export HOME=/home/ocula
su-exec ocula /app/docker-entrypoint.sh &
web=$!
base="http://127.0.0.1:3200$NEXT_PUBLIC_OCULA_BASE_PATH"
web_ready=false
for _ in {1..120}; do
  kill -0 "$pg"
  kill -0 "$web"
  if curl --noproxy '*' -fs --max-time 5 "$base/api/v1/health" >/dev/null; then
    web_ready=true
    break
  fi
  sleep 1
done
[[ $web_ready == true ]] || { echo 'Ocula Web did not become ready' >&2; exit 1; }

install -d -m 700 -o ocula-logs -g ocula-logs "$logs"
case "$(uname -m)" in
  x86_64|amd64) arch=amd64 ;;
  aarch64|arm64) arch=arm64 ;;
  *) echo 'Unsupported Agent architecture' >&2; exit 1 ;;
esac
if [[ ! -s $state/agent.json ]]; then
  node /app/standalone-agent.cjs "$base" "$logs" > "$state/agent.tmp"
  chgrp ocula-logs "$state/agent.tmp"
  chmod 640 "$state/agent.tmp"
  mv "$state/agent.tmp" "$state/agent.json"
fi
id=$(node -p "require('$state/agent.json').nodeId")
[[ $id =~ ^[a-zA-Z0-9_-]+$ ]] || exit 1
status=$(as_db psql -XAtd ocula -c "SELECT status FROM \"AgentNode\" WHERE id='$id'")
services=("$pg" "$web")
if [[ $status == active ]]; then
  started=$(date +%s)
  su-exec ocula-logs env -i PATH="$PATH" "/app/agent/dist/ocula-agent-linux-$arch" --config "$state/agent.json" &
  agent=$!
  services+=("$agent")
  for _ in {1..60}; do
    for pid in "${services[@]}"; do kill -0 "$pid"; done
    ready=$(as_db psql -XAtd ocula -c "SELECT 1 FROM \"AgentNode\" WHERE id='$id'
      AND \"logDiscovery\" IS NOT NULL AND \"lastHeartbeatAt\" >= to_timestamp($started)")
    if [[ $ready == 1 ]]; then break; fi
    sleep 1
  done
  [[ $ready == 1 ]] || { echo 'Log Agent did not become ready' >&2; exit 1; }
else
  echo 'Built-in log Agent revoked or removed. Skipping startup of this Agent.' >&2
fi
touch "$runtime"
echo 'Ocula is ready. Admin password file: /var/lib/postgresql/data/admin-password'
wait -n "${services[@]}" || true
echo 'An Ocula component stopped unexpectedly' >&2
stop_services
exit 1
