#!/usr/bin/env bash
# Fresh Ocula deployment. The pinned Compose file also lets this script run standalone.
set +x
set -euo pipefail
umask 077

revision=79e80b9a5c65ee30967e856adcd7098990624c3e
compose_hash=8cddc7f602fbc3e73995e3e7b0d40fcbb6ef9603946e928a5681c7891ac3d8db
previous_compose_hash=593647cd2167270feb6da3a455daccf72d62c7daa62b7b41087a0d89e6d151f1
release=ghcr.io/jojoshine/ocula@sha256:8fe2bc811c17ce0002161f8201a099eed6b343d1e75b42c243fc10d024b2656f
source_dir=$(cd -- "$(dirname -- "$0")" && pwd -P)
dir=/opt/ocula
port='' image='' bind='' secure='' logs=false full=''
die() { printf 'Ocula 安装中止。%s\n' "$*" >&2; exit 1; }

while (($#)); do
  case "$1" in
    --dir) dir=${2:?缺少安装目录}; shift ;;
    --port) port=${2:?缺少端口}; shift ;;
    --image) image=${2:?缺少镜像名}; shift ;;
    --public) bind=0.0.0.0 ;;
    --https) secure=true ;;
    --with-logs) logs=true ;;
    --full) full=${2:?缺少新平台域名或 IPv4 地址}; shift ;;
    -h|--help)
      cat <<'HELP'
用法：sudo bash install.sh [选项]
  --dir 绝对路径   全新安装目录，默认 /opt/ocula
  --port 端口      默认 3200，仅监听本机
  --public         监听所有 IPv4 地址，请在防火墙限制访问
  --https          使用已有 HTTPS 反向代理时启用 Secure Cookie
  --image 镜像     使用指定的可信 Ocula 镜像，默认固定版 Linux amd64
  --with-logs      在本机安装独立的 logs 服务，要求 Linux、root 和 systemd
  --full HOST      独立完整安装包，生成新证书和密钥，安装五个被动引擎（Linux x86_64）
重复执行沿用安装目录中的配置。密码仅保存在受保护的 .env 文件中。
HELP
      exit 0 ;;
    *) die "未知选项 $1，请使用 --help" ;;
  esac
  shift
done
[[ $dir == /* && $dir != / && $dir != *$'\n'* ]] || die '请指定独立的绝对路径'
[[ -z $port || $port =~ ^[1-9][0-9]{0,4}$ && $port -le 65535 ]] || die '端口应在 1 到 65535 之间'
[[ -z $image || $image =~ ^[a-zA-Z0-9][a-zA-Z0-9_./:@-]*$ ]] || die '无效的镜像名称'
[[ ! -L $dir ]] || die '安装目录不能是符号链接'
if [[ -n $full ]]; then
  [[ -f $source_dir/full/setup.sh ]] || die '请使用完整离线发行包'
  source "$source_dir/full/setup.sh"
  check_full_host
elif [[ -e $dir/full || -f $source_dir/images.tar ]]; then
  die '完整安装请指定 --full HOST，避免丢失扩展配置'
fi
if [[ -e $dir ]]; then
  [[ -d $dir && -O $dir ]] || die '请使用安装目录的所有者执行'
  if [[ -n $(find "$dir" -mindepth 1 -maxdepth 1 -print -quit) ]]; then
    if [[ ! -f $dir/.env || -L $dir/.env || ! -f $dir/docker-compose.prod.yml || -L $dir/docker-compose.prod.yml ||
          -L $dir/pgdata || -L $dir/.logs-node ]] || ! grep -qx '# Ocula fresh install v1' "$dir/.env"; then
      die '目标目录已有其他配置或数据，未作更改。请指定新的空目录'
    fi
    [[ ! -f $dir/.initialized || -s $dir/pgdata/PG_VERSION ]] || die '检测到原数据库缺失，请检查数据挂载'
    [[ -z $full || ( -f $dir/full/hostname && ! -L $dir/full && $(cat "$dir/full/hostname") == "$full" ) ]] ||
      die '仅支持新建完整平台或原地址重试，不接管其他安装'
  fi
fi
if $logs; then
  [[ $EUID == 0 && -d /run/systemd/system ]] || die '--with-logs 需要在运行 systemd 的 Linux 主机用 sudo 执行'
  if [[ ! -f $dir/.logs-node ]]; then
    for file in /etc/ocula/agent-logs.json /usr/local/bin/ocula-agent-logs /etc/systemd/system/ocula-agent-logs.service /var/lib/ocula-agent-logs; do
      [[ ! -e $file && ! -L $file ]] || die '已有日志节点或断点，请勿覆盖'
    done
    [[ $(systemctl show ocula-agent-logs.service -p LoadState --value) == not-found ]] || die '已有日志服务'
  fi
fi

# Only use packages provided by the configured OS repositories.
if ! command -v docker >/dev/null || ! docker compose version >/dev/null 2>&1 ||
   ! command -v openssl >/dev/null || ! command -v curl >/dev/null; then
  if [[ $EUID != 0 ]] || ! command -v apt-get >/dev/null; then
    die '请准备 Docker、Compose v2、curl 和 OpenSSL'
  fi
  apt-get update
  packages=(curl ca-certificates openssl)
  if ! command -v docker >/dev/null; then packages+=(docker.io); fi
  if ! docker compose version >/dev/null 2>&1; then
    plugin=''
    for pkg in docker-compose-v2 docker-compose-plugin docker-compose; do
      candidate=$(LC_ALL=C apt-cache policy "$pkg" | awk '/Candidate:/{print $2}')
      if [[ $candidate =~ ^([0-9]+:)?[2-9][0-9]*\. ]]; then plugin=$pkg; break; fi
    done
    [[ -n $plugin ]] || die '系统仓库缺少 Compose v2，请先安装 Docker Engine 和 Compose 插件'
    packages+=("$plugin")
  fi
  DEBIAN_FRONTEND=noninteractive apt-get install -y --no-remove "${packages[@]}"
fi
if ! docker info >/dev/null 2>&1 && [[ $EUID == 0 && -d /run/systemd/system ]]; then
  systemctl enable --now docker
fi
docker info >/dev/null || die '无法访问 Docker 服务'
docker compose up --help | grep -- '--wait-timeout' >/dev/null || die '请安装支持 --wait-timeout 的 Docker Compose'
for container in ocula-web ocula-postgres; do
  if docker container inspect "$container" >/dev/null 2>&1; then
    owner=$(docker inspect --format '{{index .Config.Labels "com.docker.compose.project.working_dir"}}' "$container")
    [[ -f $dir/.env && $owner -ef $dir ]] || die "已有其他部署使用 ${container}，未作更改"
  fi
done
if [[ -n $full ]]; then
  check_full_target
fi

mkdir -p "$dir"
cd "$dir"
dir=$PWD
chmod 700 .
mkdir .install-lock 2>/dev/null || die '另一个安装任务正在运行，请检查 .install-lock'
work=$dir/.install-lock
trap 'rm -rf -- "$work"' EXIT

verify_compose() {
  local digest
  digest=$(openssl dgst -sha256 -r "$1")
  # On repeat installs keep the original verified Compose file and image.
  if [[ -f .env && ${digest%% *} == "$previous_compose_hash" ]]; then return 0; fi
  [[ ${digest%% *} == "$compose_hash" ]] || die '生产 Compose 校验失败，未启动容器'
}
if [[ ! -f .env ]]; then
  if [[ -f $source_dir/docker-compose.prod.yml ]]; then
    cp "$source_dir/docker-compose.prod.yml" "$work/compose"
  else
    curl --proto '=https' --proto-redir '=https' --retry 2 --max-time 45 -fsSL \
      "https://raw.githubusercontent.com/JojoShine/ocula/$revision/deploy/docker-compose.prod.yml" -o "$work/compose"
  fi
  verify_compose "$work/compose"
  if [[ -n $full ]]; then prepare_full; fi
  if [[ -z $image ]]; then
    case "$(docker info --format '{{.Architecture}}')" in
      x86_64|amd64) image=$release ;;
      *) die '默认镜像适用于 amd64，在其他架构请用 --image 指定适配的镜像' ;;
    esac
  fi
  {
    echo '# Ocula fresh install v1'
    echo "OCULA_IMAGE=$image"
    echo "OCULA_PORT=${bind:-127.0.0.1}:${port:-3200}"
    echo "OCULA_COOKIE_SECURE=${secure:-false}"
    echo 'OCULA_ADMIN_USERNAME=admin'
    echo 'POSTGRES_DB=ocula'
    echo 'POSTGRES_USER=ocula'
    if [[ -n $full ]]; then full_settings; fi
    for key in POSTGRES_PASSWORD OCULA_ADMIN_PASSWORD OCULA_SESSION_SECRET OCULA_VAULT_KEY; do
      value=$(openssl rand -hex 32)
      printf '%s=%s\n' "$key" "$value"
    done
    unset value
  } >"$work/env"
  mv "$work/compose" docker-compose.prod.yml
  mv "$work/env" .env
else
  verify_compose docker-compose.prod.yml
fi
chmod 600 .env
# Never source .env or allow exported settings from a different stack to override it.
for key in ${!OCULA_@} ${!POSTGRES_@} ${!SMTP_@} ${!COMPOSE_@}; do unset "$key"; done
setting() { sed -n "s/^$1=//p" .env; }
address=$(setting OCULA_PORT)
[[ $address =~ ^(127\.0\.0\.1|0\.0\.0\.0):([1-9][0-9]{0,4})$ ]] || die '请检查 .env 的 OCULA_PORT'
[[ -z $port || $port == "${address##*:}" ]] && [[ -z $bind || $bind == "${address%:*}" ]] &&
  [[ -z $image || $image == "$(setting OCULA_IMAGE)" ]] && [[ -z $secure || $secure == "$(setting OCULA_COOKIE_SECURE)" ]] ||
  die '参数与已有安装不一致，已保留原配置'
files=(-f docker-compose.prod.yml)
if [[ -n $full ]]; then
  files+=(-f docker-compose.agent-tls.yml -f full/compose.yml)
  validate_full
fi
compose() { docker compose -p ocula --env-file .env "${files[@]}" "$@"; }
compose config --quiet
echo '正在启动 PostgreSQL 和 Ocula，首次运行会下载镜像并初始化数据库。'
compose up -d --wait --wait-timeout 240 || die "启动失败。请在 $dir 运行 docker compose -p ocula -f docker-compose.prod.yml ps 排查，修复后重试"
prefix=$(compose exec -T ocula printenv NEXT_PUBLIC_OCULA_BASE_PATH)
url="http://127.0.0.1:${address##*:}$prefix"
health=$(curl --noproxy '*' --max-time 10 -fsS "$url/api/v1/health")
[[ $health == *'"ok":true'* && $health == *'"service":"ocula-web"'* ]] || die '控制台健康检查未通过'
touch .initialized
printf '控制台已启动，本机地址 %s\n管理员账号 %s\n' "$url" "$(setting OCULA_ADMIN_USERNAME)"
printf '在服务器私密终端查看密码：sudo grep "^OCULA_ADMIN_PASSWORD=" %q\n' "$dir/.env"
if [[ -n $full ]]; then
  finish_full
elif [[ $address == 127.0.0.1:* ]]; then
  echo "仅监听本机。远程访问请配置 HTTPS 反向代理，或使用 SSH 端口转发。"
fi

if $logs; then
  config=/etc/ocula/agent-logs.json
  binary=/usr/local/bin/ocula-agent-logs
  unit=/etc/systemd/system/ocula-agent-logs.service
  if [[ ! -f .logs-node || $(wc -l < .logs-node) -eq 2 ]]; then
    case "$(uname -m)" in
      x86_64|amd64) arch=amd64 ;;
      aarch64|arm64) arch=arm64 ;;
      *) die '本机架构不支持日志 Agent' ;;
    esac
    name=ocula-agent-linux-$arch
    compose exec -T ocula sh -ec 'cd /app/agent/dist && sha256sum -c checksums.sha256 >&2 && cat "$1"' sh "$name" >"$work/agent"
    chmod 755 "$work/agent"
    "$work/agent" -version
    compose exec -T ocula ./node_modules/.bin/tsx -e \
      'import {renderSystemdUnit} from "./src/lib/agent-deploy";process.stdout.write(renderSystemdUnit("logs"))' >"$work/unit"
    test -s "$work/unit"
    mkdir -p /etc/ocula

    if [[ ! -f .logs-node ]]; then
      # Register through the audited admin endpoint. The token stays out of argv and logs.
      compose exec -T ocula node - "$url" >"$work/registration" <<'NODE'
const env=process.env;
const root="http://127.0.0.1:3200"+(env.NEXT_PUBLIC_OCULA_BASE_PATH||"")+"/api/v1/";
async function register(){
  const headers={"Content-Type":"application/json"};
  const helper="/app/web/src/lib/login-code.cjs";
  // Existing pre-challenge containers can still register their first logs node.
  const session=require("node:fs").existsSync(helper)
    ? await require(helper).localLogin(root)
    : await fetch(root+"auth/login",{method:"POST",headers,redirect:"error",signal:AbortSignal.timeout(12000),
        body:JSON.stringify({username:env.OCULA_ADMIN_USERNAME,password:env.OCULA_ADMIN_PASSWORD})});
  if (!session.ok) throw Error();
  headers.cookie=session.headers.get("set-cookie").split(";")[0];
  const response=await fetch(root+"agents",{method:"POST",headers,
    body:JSON.stringify({name:"本机日志发现",mode:"logs"})});
  if (response.status!==201) throw Error();
  const {agent,token}=await response.json();
  if (!agent.id || !token || agent.mode!=="logs") throw Error();
  process.stdout.write(agent.id+"\n"+JSON.stringify({mode:"logs",server:process.argv[2],token,includeEphemeralRaw:false})+"\n");
}
register().catch(()=>{console.error("注册日志节点失败，请检查管理员配置");process.exitCode=1});
NODE
      # Keep a private pending registration until the unit and config are both installed.
      mv "$work/registration" .logs-node
    fi
    tail -n 1 .logs-node >"$work/config"
    install -m 600 "$work/config" "$config"
    install -m 755 "$work/agent" "$binary"
    install -m 644 "$work/unit" "$unit"
    head -n 1 .logs-node >"$work/id"
    mv "$work/id" .logs-node
  fi
  [[ -s $config && -x $binary && -s $unit ]] || die '日志服务文件不完整，请检查原节点'
  systemctl daemon-reload
  systemctl enable --now ocula-agent-logs.service
  systemctl is-active --quiet ocula-agent-logs.service
  read -r node_id < .logs-node
  compose exec -T ocula node - "$node_id" <<'NODE'
const {PrismaClient}=require("@prisma/client");
const db=new PrismaClient();
async function check(){
  for(let i=0;i<60;i++){
    const node=await db.agentNode.findUnique({where:{id:process.argv[2]},
      select:{status:true,mode:true,lastHeartbeatAt:true,logDiscovery:true}});
    if(node?.status==="active" && node.mode==="logs" && node.logDiscovery &&
       Date.now()-node.lastHeartbeatAt<120000) {
      console.log("日志节点在线，已发现 "+node.logDiscovery.candidates.length+" 个候选文件。请在「Agent 管理 → 日志源」验证并确认。");
      return;
    }
    await new Promise(resolve=>setTimeout(resolve,1000));
  }
  throw Error();
}
check().catch(()=>{console.error("未确认日志节点心跳或首次发现，请检查 ocula-agent-logs 服务");process.exitCode=1})
  .finally(()=>db.$disconnect());
NODE
fi
