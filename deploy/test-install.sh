#!/usr/bin/env bash
# Integration test. Requires Docker Compose and no existing Ocula containers.
set -euo pipefail
umask 077
cd "$(dirname "$0")"
docker info >/dev/null
if docker ps -a --format '{{.Names}}' | grep -Ex 'ocula-(web|postgres)' >/dev/null; then
  echo '请在空闲 Docker 环境运行，检测到现有 Ocula 容器。' >&2
  exit 1
fi
work=$(mktemp -d)
work=$(cd "$work" && pwd -P)
target=$work/instance
compose() {
  docker compose -p ocula --env-file "$target/.env" -f "$target/docker-compose.prod.yml" "$@"
}
cleanup() {
  if [[ -f $target/.env && -f $target/docker-compose.prod.yml ]]; then
    owner=$(docker inspect -f '{{index .Config.Labels "com.docker.compose.project.working_dir"}}' ocula-postgres 2>/dev/null || true)
    if [[ $owner == "$target" ]]; then compose down; fi
  fi
  rm -rf "$work"
}
trap cleanup EXIT
cp install.sh "$work/"
install_ocula() { bash "$work/install.sh" --dir "$target" "$@"; }
reject() {
  if install_ocula "$@" >"$work/rejected" 2>&1; then echo "预期操作被拒绝" >&2; exit 1; fi
}
install_ocula --help >/dev/null
reject --port 65536
reject --port 0
reject --port '3200;exit'
reject --unknown
[[ ! -e $target ]]
mkdir -p "$target/pgdata"
echo keep >"$target/pgdata/marker"
reject
[[ $(cat "$target/pgdata/marker") == keep && ! -f $target/.env ]]
mv "$target/pgdata" "$work/old"
echo untouched >"$target/.env"
reject
[[ $(cat "$target/.env") == untouched ]]
mv "$target/.env" "$work/old.env"
echo 'services: {}' >"$work/docker-compose.prod.yml"
reject
[[ ! -e $target/.env ]]
rm "$work/docker-compose.prod.yml"

port=39146
args=(--port "$port")
if [[ $# == 1 ]]; then args+=(--image "$1"); fi
OCULA_ADMIN_PASSWORD=outside-value POSTGRES_PASSWORD=outside-value SMTP_HOST=invalid \
  install_ocula "${args[@]}" >"$work/install.log"
[[ -n $(find "$target/.env" -perm 0600 -print) ]]
[[ $(grep -Ec '^(POSTGRES_PASSWORD|OCULA_ADMIN_PASSWORD|OCULA_SESSION_SECRET|OCULA_VAULT_KEY)=[a-f0-9]{64}$' "$target/.env") == 4 ]]
[[ $(grep -E '^(POSTGRES_PASSWORD|OCULA_ADMIN_PASSWORD|OCULA_SESSION_SECRET|OCULA_VAULT_KEY)=' "$target/.env" | cut -d= -f2 | sort -u | wc -l) -eq 4 ]]
cp "$target/.env" "$work/original"
[[ $(curl -fsS "http://127.0.0.1:$port/api/v1/health") == *'"ok":true'* ]]
compose exec -T ocula node - <<'NODE'
const assert=require('node:assert/strict');
(async()=>{
  const env=process.env;
  assert.notEqual(env.OCULA_ADMIN_PASSWORD,'outside-value');
  assert.equal(env.SMTP_HOST,'');
  const root='http://127.0.0.1:3200/api/v1/';
  const login=await fetch(root+'auth/login',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({username:'admin',password:env.OCULA_ADMIN_PASSWORD})});
  assert.equal(login.status,200);
  const headers={cookie:login.headers.get('set-cookie').split(';')[0]};
  const packages=await (await fetch(root+'agents/packages',{headers})).json();
  assert.equal(packages.packages.filter(p=>p.available).length,4);
  assert.equal((await (await fetch(root+'agents',{headers})).json()).total,0);
})().catch(()=>{console.error('控制台验收失败');process.exitCode=1});
NODE
compose exec -T postgres psql -U ocula -d ocula -c 'CREATE TABLE install_probe(id int)' >/dev/null
install_ocula >>"$work/install.log"
cmp -s "$target/.env" "$work/original"
[[ $(compose exec -T postgres psql -U ocula -d ocula -Atc 'select count(*) from install_probe') == 0 ]]
reject --port 39147
if grep -qFf <(grep -E 'PASSWORD=|SECRET=|VAULT_KEY=' "$target/.env" | cut -d= -f2) "$work/install.log"; then
  echo '输出包含敏感信息' >&2
  exit 1
fi
echo '全新安装、登录、安装包、数据保护、重复执行通过'
