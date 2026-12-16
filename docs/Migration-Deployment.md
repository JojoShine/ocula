# Ocula 迁移部署与回滚手册

适用于把现有 Ocula 迁到一台新 Linux 主机，沿用 PostgreSQL 16 和 Docker Compose。建议保留原域名和访问路径，先演练恢复，再安排停写切换。**全新安装**可以跳过旧库备份和恢复，直接使用空数据库启动。

## 1. 迁移前准备

| 勾选 | 准备项 | 核对内容 |
| --- | --- | --- |
| ☐ | 发布版本 | 记录源机实际运行的镜像 ID、摘要、配置版本和回退镜像。目标镜像须包含拟发布的代码、Prisma 迁移和 Agent 安装包。保留准确的镜像标签或摘要，避免依赖 `latest`。 |
| ☐ | 主机和容量 | Docker Engine、Compose v2 或更高版本、可用的镜像仓库访问权限。核对 CPU 架构、时间同步、磁盘和备份空间。按实际数据库大小、恢复期间的 WAL、备份副本、镜像和业务增长预留容量。 |
| ☐ | 数据库 | 准备一致的完整逻辑备份、SHA-256 校验文件、源库业务数据基线。保留 `_prisma_migrations`、节点身份、协作成员、事件记录和通知队列。 |
| ☐ | 配置和密钥 | 单独加密保管源机实际使用的环境变量、Compose 覆盖文件、设备私钥、证据密钥、反向代理配置、TLS 证书与续期配置。密钥与数据库分开传输。 |
| ☐ | 网络 | 准备域名、DNS 切换及回退记录、HTTPS 入口和防火墙规则。允许 Agent、网关及流水线访问控制台。新主机按需访问监控目标、SSH、SNMP、SMTP。检查对端是否限制来源 IP。 |
| ☐ | 切换窗口 | 确定负责人、可接受的停写时长和数据损失范围。安排采集暂停或缓冲，记录待发邮件和群通知，确保同一时间仅有一套生产调度器工作。 |

**发布和上线分两步。** [仓库工作流](../.github/workflows/docker-publish.yml)会在推送主分支或版本标签等情况下构建并推送 Linux amd64 镜像到 GHCR。它不更新生产主机。未提交的本地文件不会进入该镜像。ARM64 控制台主机需要自行构建对应镜像，Agent 的 ARM64 安装包不能替代控制台镜像。

## 2. 准备目标机配置

使用同一发布版本的 [生产 Compose](../deploy/docker-compose.prod.yml) 和 [环境变量模板](../deploy/.env.example)。仓库根目录的 `docker-compose.yml` 仅用于本地数据库。生产数据库默认保存在 `deploy/pgdata/`，控制台容器端口为 3200。

在目标机仓库根目录执行以下命令，然后通过安全方式填写 `deploy/.env`，替换所有占位值。已有配置请先备份，避免覆盖。开发机的 `web/.env.local` 不会随 Git、镜像或生产 Compose 自动迁移。不要将真实密码、授权码、私钥或备份存入仓库。

```bash
cd deploy
umask 077
test -f .env || cp .env.example .env
chmod 600 .env
```

| 配置 | 迁移要求 |
| --- | --- |
| `OCULA_IMAGE`、`OCULA_PORT` | 指向已核验的目标镜像。默认映射到主机 3200。反向代理在本机时可设 `OCULA_PORT=127.0.0.1:3200`。数据库 5432 保持内部访问。 |
| `POSTGRES_DB`、`POSTGRES_USER`、`POSTGRES_PASSWORD` | 首次初始化前设置。生产模板直接拼接连接串，建议用十六进制随机密码。更改环境变量不会重置已有数据库的口令。 |
| `OCULA_ADMIN_USERNAME`、`OCULA_ADMIN_PASSWORD`、`OCULA_SESSION_SECRET` | 保留管理员账号及原会话密钥。轮换会话密钥会使既有登录失效。HTTPS 入口设置 `OCULA_COOKIE_SECURE=true`。 |
| `OCULA_VAULT_KEY`、`OCULA_VAULT_TTL_DAYS` | **必须保留原证据解密密钥**。原先未单独设置时，核对旧服务实际使用的回退密钥，通常为原 `OCULA_SESSION_SECRET`。不能把模板占位值当成新密钥。核对保留天数。 |
| `SMTP_HOST`、`SMTP_PORT`、`SMTP_SECURE` | 当前使用 `smtp.163.com`、`465`、`true`。确认新主机允许出站 TCP 465。 |
| `SMTP_USER`、`SMTP_PASSWORD`、`SMTP_FROM_NAME`、`SMTP_FROM_EMAIL`、`OCULA_ADMIN_EMAIL` | 从受控配置迁入账号、有效 SMTP 授权码、发件名称、发件邮箱和独立的管理员收件邮箱。成员邮箱随库迁移。若旧授权码曾明文分享，上线前换新。已启用群通知时同步 `OCULA_INCIDENT_CHANNEL` 和 `OCULA_INCIDENT_WEBHOOK`。 |

### 按已有功能补齐挂载和授权

以下变量和挂载未默认包含在生产 Compose 中。仅写进 `.env` 无法传入容器。可在目标机 `deploy/` 下创建仅本机保留的 `compose.local` 文件，按需选用以下内容。未使用的服务应删除对应行，尤其是不存在的挂载。

```yaml
services:
  ocula:
    environment:
      OCULA_DEVICE_KEY_FILE: /run/ocula/device-vault.pem
      OCULA_MONITOR_HOSTS: ${OCULA_MONITOR_HOSTS:-}
      OCULA_OPERATIONS_AGENT_IDS: ${OCULA_OPERATIONS_AGENT_IDS:-}
      OCULA_ATTACK_AUDIT_AGENT_IDS: ${OCULA_ATTACK_AUDIT_AGENT_IDS:-}
      OCULA_NETWORK_AGENT_ID: ${OCULA_NETWORK_AGENT_ID:-}
    volumes:
      - /etc/ocula/device-vault.pem:/run/ocula/device-vault.pem:ro
      - /var/lib/ocula-network:/run/ocula-network:ro
```

- **SSH 和 SNMP** 使用原 `OCULA_DEVICE_KEY_FILE` 指向的 RSA 私钥。缺失时旧凭据无法解密。核对只读挂载、文件权限及 `OCULA_MONITOR_HOSTS` 允许的监控目标。
- **外部数据** 复核调用与变更上报、可信审计来源的 Agent ID 列表。保留原授权范围，ID 与 Token 分开管理。
- **本机网络流量** 复核 [采样服务和定时器](../deploy/network/)、实际网卡名、采样目录和本机 sniff 探针 ID。历史 JSONL 文件独立于数据库，换主机时区分新旧网卡。按域名清理证据的部署还需迁移 [清理脚本及定时器](../deploy/evidence/) 和实例名。
- **Agent 也换主机时** 另存对应的 `/etc/ocula/agent*.json`、systemd 单元和自定义启动参数。日志模式还需保留 `logStateDir`（默认 `/var/lib/ocula-agent-logs`）和源日志。服务地址与 Token 参与检查点标识，换地址或重发 Token 后须核对日志续读位置。只迁移控制台且地址不变时通常无需重装 Agent。

### 访问路径和镜像

使用根路径时可直接选用对应的发布镜像。若原地址带 `/ocula`，需从已核准的发布源码在**仓库根目录**构建，或使用已带该前缀的镜像。把构建出的版本标签写入 `OCULA_IMAGE`。仅运行时设置环境变量不会改变已构建的前端路径。

```bash
docker build --build-arg NEXT_PUBLIC_OCULA_BASE_PATH=/ocula \
  -t "ocula-web:$(git rev-parse --short HEAD)-subpath" .
```

参考 [Nginx 子路径示例](../deploy/nginx/ocula.conf)，转发时保留前缀、原 Host 和 HTTPS 协议。使用本地构建镜像时，下面的拉取步骤只拉取 PostgreSQL。

## 3. 停写、备份与恢复

以下命令适用于两端均为生产 Compose 的情况。两台主机都在各自的 `deploy/` 目录中运行 Bash，先定义函数。源机若已有其他覆盖文件或项目名，沿用实际启动参数。备份应放在仓库之外的受保护目录。

```bash
set -euo pipefail
umask 077
ocula_compose() {
  local files=(-f docker-compose.prod.yml)
  if test -f compose.local; then files+=(-f compose.local); fi
  docker compose --env-file .env "${files[@]}" "$@"
}
ocula_db() {
  ocula_compose exec -T postgres sh -c 'exec "$@" -U "$POSTGRES_USER" -d "$POSTGRES_DB"' sh "$@"
}
ocula_compose config --quiet
ocula_compose config --images
```

**目标机预检。** 先确认镜像可用，目标数据目录为空且没有同名容器。只启动数据库，避免应用启动时提前建表。下文的 `YYYYMMDD-HHMM` 替换为实际迁移批次，两端保持一致。

```bash
ocula_compose pull postgres ocula
ocula_compose up -d --wait postgres
ocula_db psql -X -v ON_ERROR_STOP=1 -Atc "SELECT count(*) FROM pg_tables WHERE schemaname='public'"
```

结果必须为 `0`。已有业务表时停止操作，先核对目标库和持久化目录。不要清空已有库，也不要直接复制运行中的 `pgdata`。

**源机最终备份。** 将入口切至维护状态，暂停写入、定时清理和外部任务，记录现有镜像。先通过源机的 `ocula_compose ps` 确认操作对象。停止 Web 后保留源数据库运行。下例的 `mkdir` 在目录已存在时会停止，以防覆盖备份。

```bash
backup="$HOME/ocula-backup-YYYYMMDD-HHMM"
mkdir -m 700 "$backup"
ocula_compose images > "$backup/images.txt"
ocula_compose stop ocula
ocula_db pg_dump -Fc --no-owner --no-acl > "$backup/ocula.dump"
ocula_compose exec -T postgres pg_restore --list < "$backup/ocula.dump" > "$backup/contents.txt"
ocula_db psql -X -v ON_ERROR_STOP=1 -At > "$backup/baseline.txt" <<'SQL'
SELECT 'agents', count(*) FROM "AgentNode";
SELECT 'assets', count(*) FROM "Asset";
SELECT 'businesses', count(*) FROM "BusinessSystem";
SELECT 'risks', count(*) FROM "RiskFact";
SQL
(cd "$backup" && sha256sum ocula.dump baseline.txt > SHA256SUMS)
```

通过受控加密通道把备份目录传至目标机，密钥另行交付。源库若已有事件和成员，另核对 `Incident`、`IncidentMember`、`IncidentEmail` 等表的数量和待发送状态。此流程只迁移应用库，另有数据库角色、授权或外部存储时需独立准备。

**目标机恢复。** 将 `backup` 改为实际收到的目录。仅在空库执行一次。校验失败、恢复报错或数据基线不一致时停止切换。

```bash
backup="$HOME/ocula-backup-YYYYMMDD-HHMM"
(cd "$backup" && sha256sum -c SHA256SUMS)
ocula_db pg_restore --single-transaction --exit-on-error --no-owner --no-acl < "$backup/ocula.dump"
ocula_db psql -X -v ON_ERROR_STOP=1 -At > "$backup/restored.txt" <<'SQL'
SELECT 'agents', count(*) FROM "AgentNode";
SELECT 'assets', count(*) FROM "Asset";
SELECT 'businesses', count(*) FROM "BusinessSystem";
SELECT 'risks', count(*) FROM "RiskFact";
SQL
diff -u "$backup/baseline.txt" "$backup/restored.txt"
```

## 4. 启动、验收和切换

[镜像入口](../deploy/docker-entrypoint.sh)启动时会执行 Prisma 迁移、更新内置规则并启动 Web。后台采样、事件聚合、通知投递随之开始。演练时隔离生产监控目标，清空演练环境的 SMTP 和群机器人配置，避免重复投递。正式启动前确认旧实例已停止，检查待发队列。

```bash
ocula_compose up -d --wait --wait-timeout 180 ocula
ocula_compose ps
docker inspect --format '{{.Config.Image}} {{.Image}}' "$(ocula_compose ps -q ocula)"
ocula_compose exec -T ocula npx prisma migrate status
ocula_compose exec -T ocula sh -c 'curl -fsS "http://127.0.0.1:3200${NEXT_PUBLIC_OCULA_BASE_PATH}/api/v1/health"'
```

核对运行容器的镜像引用和镜像 ID，确认与本次发布匹配。检查迁移状态为最新。此版本应包含 `business_incidents`、`operations`、`incident_workflow`、`incident_email` 四批迁移。建议用独立数据库的 `public` schema。多 schema 共库时需额外核对 `EvidenceVault_evidenceId_fkey`，旧迁移按约束名全库查重，可能跳过该外键。

若启动失败，先在目标机查看 `ocula_compose logs --tail 100 ocula` 和 `ocula_compose ps`，检查数据库、迁移、密钥挂载和健康检查路径。日志对外分享前请脱敏。迁移失败时保持旧库可回退，先在新的演练库中定位问题。

| 验收 | 通过条件 |
| --- | --- |
| ☐ 入口和权限 | 在正式切流前通过目标机测试入口检查 HTTPS、登录、静态资源、会话和成员的业务范围。健康接口仅表示 Web 可响应，还需验证真实数据库读写。 |
| ☐ 历史和凭据 | 业务、资产、风险、成员、事件与源库一致。抽查有权查看的历史证据能解密，SSH 和 SNMP 设备能更新采样。 |
| ☐ 节点和数据 | 在「Agent 管理」核对四个平台安装包和版本，用测试节点确认心跳、采集计数和上报。核对网关、发布流水线、日志源及监控任务。 |
| ☐ 通知 | 核对管理员和成员收件地址、SMTP 状态与待发队列。获准后用测试事件核对收件、重试和重复投递情况。 |
| ☐ 正式切换 | 将代理或 DNS 指向新机，恢复采集与写入，观察至少一个完整的 10 分钟恢复验证周期。对比在线节点、请求量、异常事件和队列。记录切换时间、镜像版本与验收人。 |

## 5. 回滚

出现迁移失败、数据不一致、密钥无法解密或大面积上报异常时，保留现场并暂停切流。先在目标机运行 `ocula_compose stop ocula`，避免双写和重复通知。

- **新库尚无需要保留的写入**　使用旧机原镜像、原配置和未升级的源库恢复服务，确认健康后把入口切回并恢复采集。核对已发送的通知，避免重发。
- **新库已有新增写入**　保持维护状态，先备份新库，记录切换后的数据和通知差异。完成对账、回补或确认可接受的数据损失后再恢复旧机。不得直接用旧快照覆盖新库。
- **原机原地升级**　若旧应用与新表结构不兼容，把升级前备份恢复到独立空库，再用旧镜像连接该库。保留原库、备份和密钥直至验收结束。
