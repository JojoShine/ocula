# Sourced by install.sh only for independent full installations.
check_full_host() {
  [[ -z $port && -z $bind && -z $image ]] || die '完整包固定使用 443、3443 和本机 3200，不接受 --public、--port 或 --image'
  [[ $EUID == 0 && $(uname -m) == x86_64 && -d /run/systemd/system ]] ||
    die '完整安装需要全新的 Linux x86_64 主机、root 和 systemd'
  [[ -s /etc/ssh/ssh_host_ed25519_key.pub ]] || die '缺少本机 SSH Ed25519 公钥，无法登记引擎主机指纹'
  python3 -I -B "$source_dir/full/engines.py" check "$full" || die '请检查域名或 IPv4 地址及 Python 3.8+'
  secure=true
}

check_full_target() {
  [[ -s $source_dir/images.tar && -s $source_dir/SHA256SUMS ]] || die '请使用 package-full.sh 生成完整离线包'
  [[ $(docker info -f '{{.Architecture}}') == x86_64 ]] || die '请使用本机 x86_64 Docker 服务'
  if [[ ! -e $dir/.env ]]; then
    [[ ! -e /opt/ocula-passive && ! -L /opt/ocula-passive ]] || die '已存在被动引擎，请使用独立新主机'
    [[ -z $(docker ps -aq --filter label=com.docker.compose.project=ocula) ]] || die '已有同名 Compose 项目'
    for unit in ocula-passive.timer ocula-passive.service; do
      [[ $(systemctl show "$unit" -p LoadState) == LoadState=not-found ]] || die "检测到已有 $unit"
    done
    (cd "$source_dir" && sha256sum -c SHA256SUMS --quiet) || die '完整安装包校验失败'
  fi
}

prepare_full() {
  local release_dir=$work/new
  mkdir -p "$release_dir/full" "$release_dir/nginx"
  cp "$source_dir"/full/{compose.yml,engines.py,register.cjs,images,engine-catalog.json,ocula.yar} "$release_dir/full/"
  cp "$source_dir"/{README.md,Guide.md} "$release_dir/full/"
  cp -R "$source_dir/full/engines" "$release_dir/full/"
  cp "$source_dir/agent-tls.sh" "$source_dir/docker-compose.agent-tls.yml" "$release_dir/"
  cp "$source_dir/nginx/agent-tls.conf" "$release_dir/nginx/"
  printf '%s\n' "$full" >"$release_dir/full/hostname"
  openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out "$release_dir/full/device-vault.pem"
  OCULA_TLS_DIR="$release_dir/agent-tls" bash "$release_dir/agent-tls.sh" init "$full"
  ln -s bundle.pem "$release_dir/agent-tls/public/web.crt"
  docker image load -i "$source_dir/images.tar"
  # The release contains versioned Ocula tags only, never the global postgres/nginx tags.
  mv "$release_dir"/* .
  image=$(sed -n '1p' full/images)
}

full_settings() {
  echo "OCULA_POSTGRES_IMAGE=$(sed -n '2p' full/images)"
  echo "OCULA_NGINX_IMAGE=$(sed -n '3p' full/images)"
  echo "OCULA_CONSOLE_URL=https://$full"
  echo "OCULA_AGENT_SERVER=https://$full:3443"
  echo "OCULA_REVIEW_FROM=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
}

validate_full() {
  unset NVD_API_KEY
  [[ $(setting OCULA_CONSOLE_URL) == "https://$full" && $(setting OCULA_AGENT_SERVER) == "https://$full:3443" &&
     $(setting OCULA_COOKIE_SECURE) == true && $address == 127.0.0.1:3200 ]] || die '完整安装地址或安全配置不匹配'
  for path in full/device-vault.pem agent-tls/public/bundle.pem agent-tls/live/server.key agent-tls/live/server.crt; do
    [[ -s $path && ! -L $path ]] || die "缺少 $path，不会自动替换已有密钥"
  done
  openssl pkey -in full/device-vault.pem -check -noout >/dev/null
  openssl verify -purpose sslserver -CAfile agent-tls/public/bundle.pem agent-tls/live/server.crt
}

finish_full() {
  local result
  [[ -z $prefix ]] || die '完整包要求根路径构建'
  result=$(curl -fsS --retry 4 --retry-connrefused --max-time 10 --noproxy '*' --cacert agent-tls/public/bundle.pem \
    --resolve "$full:443:127.0.0.1" "https://$full/api/v1/health")
  [[ $result == *'"ok":true'* ]] || die 'HTTPS 控制台未就绪'
  # This endpoint must reject a missing credential even when the TLS exchange succeeds.
  result=$(curl -sS --max-time 10 --noproxy '*' --cacert agent-tls/public/bundle.pem \
    --resolve "$full:3443:127.0.0.1" -X POST -o /dev/null -w '%{http_code}' "https://$full:3443/api/v1/agents/heartbeat")
  [[ $result == 401 ]] || die "探针入口鉴权检查失败，HTTP $result"
  compose exec -T ocula sh -ec 'cd /app/agent/dist && sha256sum -c checksums.sha256 && cd /app/windows-agent/dist && sha256sum -c *.sha256'
  python3 -I -B full/engines.py install "$full" || die '被动引擎安装或自检未完成，请排查后使用原命令重试'
  printf '独立平台 https://%s 已就绪。仅向受信任客户端分发 %s/agent-tls/public/bundle.pem。\n' "$full" "$dir"
  printf '登录后点右上角「操作指南 → 接入业务」。离线手册见 %s/full/README.md 和 %s/full/Guide.md。\n' "$dir" "$dir"
  echo '1. 资产中心 → 业务系统 → 新建业务系统。SSH 主机在「资产中心 → 主机设备 → 添加设备」接入。'
  echo '2. 系统设置 → Agent 管理 → 部署与维护。安装后到「节点与健康 → 采集设置」核对端口和报文授权，在「日志源」确认文件。'
  echo '3. Windows 抓包见「Agent 管理 → 安装包下载 → Npcap 驱动」。Linux 文件检查见「检测引擎 → 规则与情报更新 → 主机文件检查」。'
  echo '4. 系统设置 → 检测引擎。在「检测引擎管理」安装实时 Suricata，在「规则与情报更新」配置 abuse.ch 订阅。'
  printf '5. 按需编辑 %s/.env 设置 SMTP、群通知和 NVD 密钥。告警收件人到「事件中心 → 告警明细 → 邮件告警」，成员邮箱到「系统设置 → 账号与权限」。\n' "$dir"
}
