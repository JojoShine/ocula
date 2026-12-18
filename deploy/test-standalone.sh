#!/usr/bin/env bash
# Black-box test against a disposable volume and synthetic access log.
set -euo pipefail
image=${1:-ocula:standalone}
work=$(mktemp -d)
name="ocula-standalone-test-$$"
volume=$(docker volume create)
cleanup() {
  if [[ -s $work/id ]]; then docker rm -f "$(cat "$work/id")" >/dev/null; fi
  docker volume rm "$volume" >/dev/null
  rm -rf "$work"
}
trap cleanup EXIT
mkdir "$work/logs"
printf '%s\n' '192.0.2.1 - - [08/Dec/2026:12:00:01 +0800] "GET /api/demo HTTP/1.1" 200 30 "-" "test"' >"$work/logs/access.log"
chmod 755 "$work/logs"
chmod 644 "$work/logs/access.log"
start() {
  docker run -d --pull never --name "$name" -p 127.0.0.1::3200 -v "$volume:/var/lib/postgresql/data" \
    -v "$work/logs:/var/log/nginx:ro" "$image" >"$work/id"
  for _ in {1..90}; do
    state=$(docker inspect -f '{{.State.Status}}/{{.State.Health.Status}}' "$name")
    if [[ $state == running/healthy ]]; then
      url="http://$(docker port "$name" 3200/tcp)"
      path=$(docker exec "$name" printenv NEXT_PUBLIC_OCULA_BASE_PATH)
      health=$(curl --noproxy '*' -fsS --max-time 10 "$url$path/api/v1/health")
      [[ $health == *'"ok":true'* ]]
      return
    fi
    if [[ $state == exited/* ]]; then break; fi
    sleep 2
  done
  echo "启动失败 $state" >&2
  exit 1
}
check() {
  docker exec -i "$name" node - <<'NODE'
const assert=require('node:assert/strict');
const fs=require('node:fs');
(async()=>{
  const base='http://127.0.0.1:3200'+(process.env.NEXT_PUBLIC_OCULA_BASE_PATH||'')+'/api/v1/';
  const password=fs.readFileSync('/var/lib/postgresql/data/admin-password','utf8').trim();
  assert.match(password,/^[a-f0-9]{64}$/);
  const login=await require("/app/web/src/lib/login-code.cjs").localLogin(base,{
    OCULA_ADMIN_USERNAME:'admin', OCULA_ADMIN_PASSWORD:password,
    OCULA_SESSION_SECRET:fs.readFileSync('/var/lib/postgresql/data/session-secret','utf8').trim(),
  });
  assert.equal(login.status,200);
  const headers={cookie:login.headers.get('set-cookie').split(';')[0]};
  const agents=await (await fetch(base+'agents',{headers})).json();
  assert.equal(agents.total,1);
  const agent=agents.agents[0];
  assert.equal(agent.mode,'logs');
  assert.ok(agent.online);
  assert.equal(agent.logCollections.length,0);
  const view=await (await fetch(base+'agents/log-sources?agentId='+agent.id,{headers})).json();
  assert.ok(view.candidates.some(c=>c.path==='/var/log/nginx/access.log' && c.verification.status==='verified'));
  console.log(agent.id,require('node:crypto').createHash('sha256').update(password).digest('hex'));
})().catch(e=>{console.error(e.name,e.code,e.stack?.split('\n').find(line=>line.includes('[stdin]')));process.exitCode=1});
NODE
  docker exec -u postgres "$name" psql -Atd ocula -c 'show listen_addresses' | grep -x ''
}
start
check > "$work/first"
if docker run --rm --pull never -v "$volume:/var/lib/postgresql/data" "$image" >"$work/lock" 2>&1; then
  echo '未拒绝并发使用同一个数据卷' >&2
  exit 1
fi
grep -q 'already in use' "$work/lock"
docker stop -t 35 "$name" >/dev/null
[[ $(docker inspect -f '{{.State.ExitCode}}' "$name") == 0 ]]
docker rm "$name" >/dev/null
: >"$work/id"
start
check > "$work/second"
cmp -s "$work/first" "$work/second"
docker exec -u postgres "$name" psql -d ocula -c "UPDATE \"AgentNode\" SET status='revoked'" >/dev/null
docker stop -t 35 "$name" >/dev/null
docker rm "$name" >/dev/null
: >"$work/id"
start
[[ $(docker exec -u postgres "$name" psql -Atd ocula -c 'SELECT status FROM "AgentNode"') == revoked ]]
echo '拒绝卷并发、保留节点撤销状态、单容器启动、登录、数据库隔离、日志发现、停机及重建后凭据与节点复用通过'
