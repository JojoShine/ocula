# Ocula 全新部署、迁移与回滚手册

## 迁移前先核对功能范围

**需要复制完整产品能力，同时隔离原有业务和凭据时，使用[完整独立安装包](Fresh-Full.md)。** 在构建机生成离线包，在新服务器运行 `sudo bash install.sh --full 新域名或IPv4`。无需访问原平台，无需导入数据库或复制 .env。下文的停写和备份步骤仅适用于保留原数据的迁移。

| 目标 | 需要准备 | 上线验收 |
| --- | --- | --- |
| 新建独立平台 | 先启动单镜像，或部署 Web 和持久化 PostgreSQL。官方镜像启动时执行迁移并初始化内置规则。配置 HTTPS 入口后再从新平台注册节点。 | 健康检查通过，重启后配置仍在。核对节点心跳和最后采集时间，基线从新数据开始学习。 |
| 保留原平台历史 | 备份并恢复数据库、原始证据加密密钥、设备密钥文件、会话配置、外部存储和挂载。切流前停旧实例，保留回滚副本。 | 若保留原访问地址、证书信任和数据库中的节点凭据，原探针通常无需重装。逐台核对心跳、历史证据解密和设备采样。改地址或私有 CA 时按[探针接入手册](Agent-Enrollment.md)更新配置。 |
| 还原业务和行为分析 | 核对控制台和上报地址、子路径、证书链、反向代理、可信转发来源、业务域名及端口。探针装在能看到业务流量或日志的节点。 | 做一次正常业务访问，检查 API 归属、来源 IP、状态码和是否重复计数。普通访问日志无法还原响应正文。高敏响应分析需要经授权采集解密后的流量，Windows 抓包还需 Npcap。核对基线有效窗口及未参与学习的原因。 |
| 还原扩展检测 | 单独部署所需检测引擎和采集服务，核对 `OCULA_ENGINE_URL`、各来源授权、规则、日志或流量输入。为漏洞库和威胁情报配置所需密钥及出网或镜像。 | 按引擎核对最近处理时间、输入量，按数据源核对最近同步结果。仅有 Web 健康检查和探针心跳无法证明这些功能已生效。 |
| 还原研判和通知 | 保留 `OCULA_REVIEW_FROM` 首次启用时刻，未配置时为对照预览，通知沿用原策略。核对 SMTP、群通知、接收人和待发队列。 | 演练时隔离真实投递。切换后核对事件和通知状态，避免两个实例同时采集或发送。 |

使用仓库的生产 Compose 时，逐项核对 Web 服务的 `environment`、`env_file` 和只读挂载。Compose 命令通过 `--env-file` 指定的文件用于变量替换，未引用的变量不会自动进入容器。私有 CA 只分发公开信任证书，私钥留在签发端。

## 全新部署，只采集新环境数据

新环境独立运行，旧环境可以照常使用。无需复制旧数据库、日志、采集断点、Agent Token、旧密钥或自定义采集脚本。

探针接入和证书续签见[通用探针部署与证书轮换](Agent-Enrollment.md)。已有 HTTPS 入口可以继续使用，新内网环境可选择独立的私有 CA。

### 单镜像部署

适用于单机部署。服务器只需 Docker，镜像已包含 Web、PostgreSQL 16、数据库迁移、内置规则和 Agent。任选一种方式取得镜像。

- **仓库拉取**　执行 `image=ghcr.io/jojoshine/ocula:standalone` 和 `docker pull "$image"` 获取 Linux amd64 版。固定版本可使用对应提交的 `standalone-sha-<短提交号>` 标签。`latest` 用于外接数据库的 Web 版。
- **离线导入**　在 Linux amd64 目标机执行 `docker load -i ocula-standalone-linux-amd64.tar.gz`，然后设置 `image=ocula:standalone-amd64`。
- **源码构建**　在项目根目录运行 `docker build --target standalone -t ocula:standalone .`，然后设置 `image=ocula:standalone`。支持原生 amd64 和 arm64。需要子路径时，在构建时增加 `--build-arg NEXT_PUBLIC_OCULA_BASE_PATH=/ocula`。

在同一个终端启动。下面的例子会发现本机 Nginx 访问日志。如果没有该目录或暂时只需要控制台，去掉 `--mount` 所在行。

```bash
docker run -d --name ocula --restart unless-stopped --stop-timeout 35 \
  -p 127.0.0.1:3200:3200 \
  -v ocula-data:/var/lib/postgresql/data \
  --mount type=bind,src=/var/log/nginx,dst=/var/log/nginx,readonly \
  "$image"
docker ps --filter name=ocula
```

等状态变为 `healthy` 后访问 `http://127.0.0.1:3200`，账号为 `admin`。在服务器私密终端执行 `docker exec ocula cat /var/lib/postgresql/data/admin-password` 读取随机密码。远程访问可在自己电脑上运行 `ssh -N -L 3200:127.0.0.1:3200 用户名@服务器地址`，也可另配 HTTPS 反向代理。邮件提醒按需通过 `--env-file` 注入下文的 SMTP 和通知设置，凭据文件请限制为仅所有者可读写。

**日志范围**　内置节点「容器日志发现」只能发现容器内可见、可读的文件。在「Agent 管理 → 日志源」确认候选文件后才开始采集，建议保留只读挂载和仅采集新增日志。可用 `docker exec -u ocula-logs ocula test -r /var/log/nginx/access.log` 检查权限。没有访问权限时，仅向对应用户授予必要的目录遍历和日志读取权限。需按宿主机进程、服务配置做全面发现，或采集其他机器时，在相应主机安装独立 Agent。撤销内置节点后，重启不会自动注册新节点。

**数据卷**　首次运行使用一个新的命名卷，不要挂载原 Compose 的 `pgdata`。卷中包含数据库、登录及加密密钥、节点配置与采集断点，请按敏感数据保护。数据库只监听容器内 Unix 套接字。更换镜像或追加挂载时先执行 `docker stop -t 35 ocula`、`docker rm ocula`，保留卷并用同一卷名重新启动。全新独立环境使用新的卷名。不要让多个容器共用一个运行中的卷。

在 Linux amd64 构建机上可用以下命令制作离线包。传输后用 `sha256sum -c ocula-standalone-linux-amd64.tar.gz.sha256` 校验。

```bash
docker build --target standalone -t ocula:standalone-amd64 .
bash deploy/test-standalone.sh ocula:standalone-amd64
mkdir -p deploy/dist
cd deploy/dist
docker save ocula:standalone-amd64 | gzip -1 > ocula-standalone-linux-amd64.tar.gz
sha256sum ocula-standalone-linux-amd64.tar.gz > ocula-standalone-linux-amd64.tar.gz.sha256
```

### 一键部署

把 [install.sh](../deploy/install.sh) 复制到新服务器的临时目录，在脚本所在目录执行以下命令。默认安装到 `/opt/ocula`，首次运行请使用全新目录。脚本可以单独运行，会下载并校验对应版本的 Compose 文件。若服务器无法访问 GitHub 原始文件，可将配套的 [docker-compose.prod.yml](../deploy/docker-compose.prod.yml) 放在脚本旁。

```bash
sudo bash install.sh --with-logs
```

默认镜像适用于 Linux amd64。需能获取 GHCR 的 Ocula 镜像及 Docker Hub 的 PostgreSQL 16 镜像。准备 Bash、Docker Engine、支持 `--wait-timeout` 的 Compose v2、curl 和 OpenSSL。以 root 运行且有 APT 时，脚本会尝试从已有软件源补齐缺少的依赖。软件源不提供 Compose v2 时，需预装 Docker 和 Compose 插件。

| 选项 | 用途 |
| --- | --- |
| 无选项 | 安装控制台与数据库，生成随机密码和独立密钥，等待健康检查通过。 |
| `--with-logs` | 使用 systemd 安装本机日志节点，注册、开机自启并验证首次心跳和发现结果。可在安装控制台之后追加此选项。 |
| `--port 8200` | 更换主机端口，默认 3200。 |
| `--public` | 监听所有 IPv4 地址，需自行限制网络访问范围。 |
| `--https` | 在已有 HTTPS 反向代理后启用 Secure Cookie。域名、证书和代理需自行配置。 |
| `--dir /srv/ocula` | 指定安装目录，重复执行时使用同一路径。 |
| `--image 镜像名` | 使用可信的兼容镜像，例如本机预先构建的 ARM64 或子路径版本。 |

**首次访问**　默认仅本机可访问。远程管理时在自己电脑上运行 `ssh -N -L 3200:127.0.0.1:3200 用户名@服务器地址`，保持连接并打开 `http://127.0.0.1:3200`。用户名为 `admin`。在服务器私密终端执行 `sudo grep '^OCULA_ADMIN_PASSWORD=' /opt/ocula/.env` 查看密码。自定义目录、端口或子路径时相应调整。

**开始采集**　已使用 `--with-logs` 时，直接在「Agent 管理 → 日志源」选择「本机日志发现」，验证并确认目标文件，保留「首次接入只采集新增日志」。日志在其他服务器时，请在对应主机部署节点，并提供该主机可访问的控制台地址。

**重复执行**　脚本复用原配置和数据库，拒绝覆盖其他部署。保持原参数重试即可。修改 SMTP 等配置后可重新执行脚本应用变更。若安装异常中断留下 `.install-lock`，先确认没有安装任务运行，再检查该目录。不要删除 `.env`、`pgdata` 或 `.logs-node`。一键安装成功后可跳过下面的手动部署和旧库迁移步骤。

### 手动部署

### 1. 启动控制台和空数据库

在新 Linux 主机上准备 Docker Engine 和 Compose v2。使用同一版本的 [生产 Compose 文件](../deploy/docker-compose.prod.yml) 和 [配置模板](../deploy/.env.example)。以下示例在仓库根目录执行，适用于 Linux amd64、独立域名根路径和本机 HTTPS 反向代理。

```bash
cd deploy
umask 077
test ! -e .env && test ! -e pgdata && cp .env.example .env
```

如果已有 `.env` 或 `pgdata`，先换到全新部署目录，避免连接已有数据库。编辑新建的 `.env`，替换模板占位值。

- 分别设置新的 `POSTGRES_PASSWORD`、`OCULA_ADMIN_PASSWORD`、`OCULA_SESSION_SECRET` 和 `OCULA_VAULT_KEY`。可分别用 `openssl rand -hex 32` 生成，独立保管。
- 选择对应版本的 `OCULA_IMAGE`，例如 `ghcr.io/jojoshine/ocula:sha-4884e5a`。本机反向代理使用 `OCULA_PORT=127.0.0.1:3200` 和 `OCULA_COOKIE_SECURE=true`。若入口带 `/ocula`，请按下文「访问路径和镜像」选择相应镜像。
- 邮件提醒、设备监控和旁路采集按需开启。只采集访问日志时，可跳过 SMTP、SSH 监控和旁路探针配置。

```bash
docker compose --env-file .env -f docker-compose.prod.yml config --quiet
docker compose --env-file .env -f docker-compose.prod.yml up -d --wait --wait-timeout 180
docker compose --env-file .env -f docker-compose.prod.yml ps
curl -fsS http://127.0.0.1:3200/api/v1/health
```

Compose 会启动 PostgreSQL 16 和控制台，应用首次启动自动建表并初始化内置规则。子路径部署的健康检查地址为 `http://127.0.0.1:3200/ocula/api/v1/health`。配置新环境的 HTTPS 入口，确认管理员可以登录，目标主机也能访问该入口。

### Linux 统一节点部署与旧节点切换

先部署包含 `20261217090000_unified_agent` 数据库迁移的 Web 版本，确认「安装包下载」的版本至少为 0.4.0。此迁移增加可选的采集配置和访问来源标记，不修改原节点模式和历史记录。

- **新服务器**　在「部署与维护」选择统一 Agent，使用专用 Token。服务名为 `ocula-agent-unified`，配置在 `/etc/ocula/agent-unified.json`，断点在 `/var/lib/ocula-agent-unified/`。保留节点身份迁移时单独保护配置和断点，避免同一 Token 多实例运行。配置中的控制台地址或 Token 变化会改变断点命名空间。
- **已有多个节点**　先核实原文件、目录权限、日志格式、网卡和端口。新节点上线后，先核实发现结果和主机指标。旧模式升级二进制不会自动合并节点。安排切换时记录旧节点最后确认进度，停止重叠来源后再确认新节点的文件并按需开启旁路。新凭据不会自动继承旧断点，切换期间可能有缺口或重复。保留旧配置与断点，验收前先不要吊销旧凭据。
- **业务与回退**　把统一节点重新关联到对应业务，验证主机指标、已确认行数、请求量、告警与错误率。需要回退时先暂停新节点的对应模块，再恢复原服务。原有镜像、反向代理、journal 适配器和单容器内置日志节点仍独立运行。

### 2. 只采集接入后新增的日志

Agent 0.5.32 起，接入访问日志时会保留格式中可识别的来源 IP。Nginx JSON 日志可加入 `"remote_addr":"$remote_addr"`，自定义格式使用 `$remote_addr`，标准 combined 使用首列地址。请核对 Nginx 的真实地址配置和日志访问权限。不要把客户端可控的转发头映射为来源。格式没有地址时不会推算，也不会回补历史。

1. 在新控制台「Agent 管理 → 部署与维护」为每台日志所在的 Linux 主机部署 `logs（只读访问日志）` 节点，使用新节点凭据和新控制台地址。业务与控制台同机时也要部署这个服务。可用 SSH 部署，或从「安装包下载」获取程序后手动安装。
2. 在「日志源」选择在线节点，等待自动发现或点击「发现日志」。确认 Agent 能读取目标文件。只有容器标准输出或 journal 时，需先将访问日志写入可读文件。
3. 选择文件，保持勾选「首次接入只采集新增日志」，验证并确认采集。验证会在本机抽样，首次采集从实际启动时的文件末尾开始。空文件需先产生可验证的请求。已接入过的来源会按已有断点续读。
4. 等到状态变为「采集中」后发起一次测试请求，检查已确认行数是否增长。业务归属规则在新环境按需新建。

## 保留原数据时的迁移流程

以下章节仅用于延续已有数据和节点身份的迁移。建议保留原域名和访问路径，先演练恢复，再安排停写切换。

### 先确定迁移范围

| 场景 | 需要迁移或配置的内容 |
| --- | --- |
| 新建一个空系统 | Web 镜像、PostgreSQL、生产环境变量和 HTTPS 入口。需要采集的主机单独安装 Agent。 |
| 只换控制台，采集目标仍在原机 | 恢复原库或连接原库，带上 Compose 配置、密钥及挂载，切换入口。保留原机 Agent。逐个检查回连地址，尤其是指向本机的地址。 |
| 整机迁走并下线原机 | 完成上一行的工作，再迁移业务服务、日志、采集器和本机监控。日志发现只能看到 Agent 所在主机可读的文件。 |

**当前部署注意事项（Agent 0.3.0）**

- 现网在 `/opt/ocula` 使用 `docker-compose.yml`、`docker-compose.override.yml` 和 `.env`。覆盖文件指定了实际镜像和挂载。先在该目录用 `docker compose config --images` 和 `docker compose ps` 核对，单看 `OCULA_IMAGE` 可能得到旧版本。控制台入口带 `/ocula`，要保留相同构建前缀和反向代理规则。迁移时可用 `docker image save` 和 `docker image load` 转移现用镜像，或按第 2 节重建。
- 数据库保存节点身份、已确认的采集配置和发现结果。**最终备份必须包含新注册的日志节点**。上线前的回滚备份缺少该节点，直接恢复后原 Token 无法通过认证。节点上的 Token 配置、日志和断点需另行保留。
- `ocula-agent` 旁路探针与 `ocula-agent-logs` 日志节点使用独立配置和凭据。两者通过域名连接控制台。保留域名、子路径、数据库和原采集主机时，通常无需重装。独立日志节点首次巡检只建立候选清单，需在「Agent 管理 → 日志源」验证并确认才采集文件。
- 另有自定义 `ocula-nginx-log` 服务从 systemd journal 读取 Nginx 访问记录，当前通过回环地址上报。只换控制台时，需调整该服务的 `OCULA_API_BASE` 或保留旧机本地转发，并验证上报。切换到文件采集前核对流量范围，避免同一批访问记录重复入库。
- 本机网络采样通过只读目录挂载给控制台。控制台移走后，旧机采样文件不会自动同步到新机。迁移时要决定监控哪台主机，重新核对采样位置、网卡和关联的节点 ID。

### 整机迁移时的宿主机清单

| 服务 | 需要保留或重建的内容 |
| --- | --- |
| 旁路与日志 Agent | 对应的 systemd 单元、安装程序、`/etc/ocula/agent.json`、`/etc/ocula/agent-logs.json`。配置文件仅允许所有者读写。日志节点还需 `/var/lib/ocula-agent-logs/` 中的检查点、待确认批次、原日志及轮转文件。 |
| 自定义 Nginx 采集器 | `ocula-nginx-log.service`、`/usr/local/lib/ocula/ocula_nginx_access.py`、`/etc/ocula/nginx-log.token`、`/var/lib/ocula-nginx-log/`，以及 Nginx 到 journal 的日志规则。新机 journal 可能无法识别旧游标，应记录最后上报时间并核对切换边界。 |
| 监控与清理任务 | `ocula-network` 的服务和定时器、`/opt/ocula-network/`、`/var/lib/ocula-network/`、证据过期清理脚本及已启用的定时器实例。按需恢复并验证。 |

同一节点迁到新机器时，先停旧服务再复制状态，每份 Token 同时只运行一个实例。换机器或复制文件可能改变文件标识。即使路径相同，也要核对最后确认位置、是否出现断点缺失及重复上报。仅做日志发现、尚未确认文件的节点无需迁移历史采集进度。

## 1. 迁移前准备

| 勾选 | 准备项 | 核对内容 |
| --- | --- | --- |
| ☐ | 发布版本 | 记录源机实际运行的镜像 ID、摘要、配置版本和回退镜像。目标镜像须包含拟发布的代码、Prisma 迁移和 Agent 安装包。保留准确的镜像标签或摘要，避免依赖 `latest`。 |
| ☐ | 主机和容量 | Docker Engine、Compose v2 或更高版本、可用的镜像仓库访问权限。核对 CPU 架构、时间同步、磁盘和备份空间。按实际数据库大小、恢复期间的 WAL、备份副本、镜像和业务增长预留容量。 |
| ☐ | 数据库 | 准备一致的完整逻辑备份、SHA-256 校验文件、源库业务数据基线。保留 `_prisma_migrations`、节点身份、协作成员、事件记录和通知队列。 |
| ☐ | 配置和密钥 | 单独加密保管源机实际使用的环境变量、Compose 覆盖文件、设备私钥、证据密钥、反向代理配置、TLS 证书与续期配置。密钥与数据库分开传输。 |
| ☐ | 网络 | 准备域名、DNS 切换及回退记录、HTTPS 入口和防火墙规则。允许 Agent、网关及流水线访问控制台。新主机按需访问监控目标、SSH、SMTP。检查对端是否限制来源 IP。 |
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
| `SMTP_USER`、`SMTP_PASSWORD`、`SMTP_FROM_NAME`、`SMTP_FROM_EMAIL`、`OCULA_ADMIN_EMAIL` | 从受控配置迁入账号、有效 SMTP 授权码、发件名称、发件邮箱和独立的管理员收件邮箱。成员邮箱随库迁移。若旧授权码曾明文分享，上线前换新。已启用群通知时同步 `OCULA_INCIDENT_CHANNEL` 和 `OCULA_INCIDENT_WEBHOOK`。将 `OCULA_CONSOLE_URL` 设为用户可访问的 HTTPS 控制台根地址，含部署子路径，勿带密码、查询参数或锚点。 |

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

- **SSH 和历史 SNMP 凭据** 使用原 `OCULA_DEVICE_KEY_FILE` 指向的 RSA 私钥。缺失时旧凭据无法解密。核对只读挂载、文件权限及 `OCULA_MONITOR_HOSTS` 允许的监控目标。
- **外部数据** 复核调用与变更上报、可信审计来源的 Agent ID 列表。保留原授权范围，ID 与 Token 分开管理。
- **本机网络流量** 复核 [采样服务和定时器](../deploy/network/)、实际网卡名、采样目录和本机 sniff 探针 ID。历史 JSONL 文件独立于数据库，换主机时区分新旧网卡。按域名清理证据的部署还需迁移 [清理脚本及定时器](../deploy/evidence/) 和实例名。
- **Agent 也换主机时** 另存对应的 `/etc/ocula/agent*.json`、systemd 单元和自定义启动参数。日志模式还需保留 `logStateDir`（默认 `/var/lib/ocula-agent-logs`）和源日志。服务地址与 Token 参与检查点标识，换地址或重发 Token 后须核对日志续读位置。只迁移控制台且地址不变时通常无需重装 Agent。

### VPN 下传输 Web 增量包

在项目根目录运行 [分块上传脚本](../deploy/upload-release.sh)。目标应为 Linux 服务器上的新文件路径，使用已验证的 SSH 主机和密钥登录。若使用已登录的 SSH 复用会话，可将 `OCULA_SSH_SOCKET` 设为该会话的控制套接字路径。

```bash
bash deploy/upload-release.sh ./web.tgz deploy@server /opt/ocula/releases/VERSION/context/web.tgz
```

每块 128 KiB，单路限速 192 Kbit/s。中断后用原文件和相同路径重跑，脚本会跳过已通过 SHA-256 校验的块。整包校验通过后才生成目标文件，遇到同名不同内容会停止。脚本只负责上传，构建镜像和切换服务仍需单独执行。

### 访问路径和镜像

使用外部 PostgreSQL 且入口固定在 `/ocula` 的 Compose 部署，可直接设置 `OCULA_IMAGE=ghcr.io/jojoshine/ocula:subpath-ocula`，也可用 `subpath-ocula-sha-<短提交号>` 固定版本。反向代理需保留路径前缀。此镜像的健康检查路径为 `/ocula/api/v1/health`。

使用根路径时可直接选用对应的发布镜像。若原地址带 `/ocula`，需从已核准的发布源码在**仓库根目录**构建，或使用已带该前缀的镜像。把构建出的版本标签写入 `OCULA_IMAGE`。仅运行时设置环境变量不会改变已构建的前端路径。

```bash
docker build --build-arg NEXT_PUBLIC_OCULA_BASE_PATH=/ocula \
  -t "ocula-web:$(git rev-parse --short HEAD)-subpath" .
```

参考 [Nginx 子路径示例](../deploy/nginx/ocula.conf)，转发时保留前缀、原 Host 和 HTTPS 协议。使用本地构建镜像时，下面的拉取步骤只拉取 PostgreSQL。

## 3. 停写、备份与恢复

以下命令在各自的 Compose 目录中用 Bash 执行。源机进入 `/opt/ocula`，采用仓库模板的目标机进入 `deploy/`。如使用其他覆盖文件或项目名，沿用实际启动参数。备份应放在仓库之外的受保护目录。

```bash
set -euo pipefail
umask 077
ocula_compose() {
  local files=(-f docker-compose.prod.yml)
  if test -f docker-compose.prod.yml; then
    if test -f compose.local; then files+=(-f compose.local); fi
  elif test -f docker-compose.yml && test -f docker-compose.override.yml; then
    files=(-f docker-compose.yml -f docker-compose.override.yml)
  else
    echo "未找到已知的生产 Compose 文件，请核对当前目录" >&2
    return 1
  fi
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
ocula_compose pull postgres
# 仅在使用仓库镜像且尚未导入本地镜像时执行 ocula_compose pull ocula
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

核对运行容器的镜像引用和镜像 ID，确认与本次发布匹配。检查迁移状态为最新。Agent 0.3.0 对应的控制台共有 31 批迁移，最后一批为 `20261216070000_log_discovery`。建议用独立数据库的 `public` schema。多 schema 共库时需额外核对 `EvidenceVault_evidenceId_fkey`，旧迁移按约束名全库查重，可能跳过该外键。

若启动失败，先在目标机查看 `ocula_compose logs --tail 100 ocula` 和 `ocula_compose ps`，检查数据库、迁移、密钥挂载和健康检查路径。日志对外分享前请脱敏。迁移失败时保持旧库可回退，先在新的演练库中定位问题。

| 验收 | 通过条件 |
| --- | --- |
| ☐ 入口和权限 | 在正式切流前通过目标机测试入口检查 HTTPS、登录、静态资源、会话和成员的业务范围。健康接口仅表示 Web 可响应，还需验证真实数据库读写。 |
| ☐ 历史和凭据 | 业务、资产、风险、成员、事件与源库一致。抽查有权查看的历史证据能解密，SSH 设备能更新采样。 |
| ☐ 节点和数据 | 在「Agent 管理」核对四个平台安装包和版本，用测试节点确认心跳、采集计数和上报。核对网关、发布流水线、日志源及监控任务。 |
| ☐ 通知 | 核对管理员和成员收件地址、SMTP 状态与待发队列。获准后用测试事件核对收件、重试和重复投递情况。 |
| ☐ 正式切换 | 将代理或 DNS 指向新机，恢复采集与写入，观察至少一个完整的 10 分钟恢复验证周期。对比在线节点、请求量、异常事件和队列。记录切换时间、镜像版本与验收人。 |

### 迁移版本盘点和厂商公告

1. 在「主机设备 → 版本与固件」检查各来源的核对时间。联网环境可点「立即同步在线漏洞库」，也可沿用定时同步。控制台通过 HTTPS 读取 Tomcat 9（`https://tomcat.apache.org/security-9.html`）、curl（`https://curl.se/docs/vuln.json`） 和银河麒麟 V10 SP3 2403 x86_64 更新仓库（`https://update.cs2c.com.cn/NS/V10/V10SP3-2403/os/adv/lic/updates/x86_64/repodata/repomd.xml`）。麒麟仓库摘要变化时重新下载并校验压缩元数据。CentOS 7 使用随版本发布的归档快照。
2. 隔离网络可由管理员在联网控制台「导出离线库」，在同版本目标控制台暂停定时同步后「导入离线库」。导入会替换保存的 CVE 规则，请先导出备份。只传递可信来源的文件。完整迁移数据库时会保留已保存的规则和厂商数据，无需重复导入。导入的数据时间代表联网端的核对时间。
3. 对目标网络的 SSH 主机执行「批量深度盘点」，统一 Agent 使用 0.5.30 或更新版本并等待新盘点上报。展开组件明细核对完整包版本、容器版本来源和盘点时间。离线库不包含主机清单，导入不会刷新主机盘点。
4. 抽查「厂商公告核对」中的版本和排除依据。缺少明确修复记录时，构建日期不能证明已回补。对「回补待核实」的条目，结合对应发行版和实际安装包复查。官网读取失败会保留上次可用数据，没有缓存时使用内置快照。

### 部署内网范围

`OCULA_INTERNAL_IPS` 可用逗号分隔单个 IP 与 CIDR 网段。例如 `192.0.2.0/24,198.51.100.8`。只填写本部署已核实的范围，更新 Web 后生效。机器能否访问互联网与对端归属是两项独立判断。网段长度不能是 0。

如需重评历史线索，将 `RANGES` 设为本次新增且已经生效的网段。先核对预览数量，再把返回的 `batch` 赋给 `BATCH`。仅处理待核实的外联线索，保留独立的大量外发、周期连接及人工结论，变更写入审计。

```bash
ocula_compose exec -T ocula node_modules/.bin/tsx prisma/review-networks.ts --preview "$RANGES"
ocula_compose exec -T ocula node_modules/.bin/tsx prisma/review-networks.ts --apply "$RANGES" "$BATCH"
```

### 保留历史字段时的复核

从旧版升级后，先备份数据库并确认 `20261218084500_collection_quality` 已完成。以下命令在 Web 容器中运行。新库无需回填。

```bash
ocula_compose exec -T ocula node_modules/.bin/tsx prisma/review-fields.ts --preview
```

核对候选数量和原因，记录输出的 `batch`。经确认后将其赋给 `BATCH` 再执行。此操作将未人工复核的疑似旧匹配转为待复核，保留历史峰值、风险证据和审计记录。候选有变时重新预览。

```bash
ocula_compose exec -T ocula node_modules/.bin/tsx prisma/review-fields.ts --apply "$BATCH"
```

如仅复核请求体未解析文本的 JWT 与 `$.header`、`$.body` 中缺少具体字段语义的号码，在预览与执行命令末尾均追加 `--weak-request`。该模式也覆盖已有检测版本的未复核记录。

需要撤回时执行 `ocula_compose exec -T ocula node_modules/.bin/tsx prisma/review-fields.ts --rollback "$BATCH"`。只恢复仍处于该批次待复核状态的记录。旧版无法区分这些状态，回切旧 Web 后可能重新展示未复核的标签。

在业务系统检查「采集质量」。统一 Agent 0.4.9 起补充连接对端、转发地址链和客户端类型。只有核实代理会正确处理转发头后，才在 Web 的 `OCULA_TRUSTED_PROXY_HOPS` 中按 `节点ID@代理IP` 填写受信跳点，多项用英文逗号分隔。未登记时保留连接对端。心跳时差包含传输延迟，持续偏大时应核对节点与接收端的时钟同步。

「风险研判 → 攻击记录」默认收起来源仍为回环地址、与目标相同的本机地址或已登记中转地址的记录。已证实影响和已还原的其他客户端仍计入默认统计。可以切换到「本机与代理」复核原始记录，或选「全部来源」查看全量。若 Docker 网桥仅用于中转，在 Web 环境变量 `OCULA_LOCAL_HOPS` 中按 `节点ID@网桥IP` 登记，多项用英文逗号分隔。该设置不会授予转发头信任。请核对实际网桥地址，避免把其他内网设备当作本机。

CrowdSec 路径探测按探针核对 `OCULA_LOCAL_HOPS`、`OCULA_TRUSTED_PROXY_HOPS` 和独享地址映射 `OCULA_NODE_IP_MAP`。若来源仍是已登记的连接对端，仅保留观察，不参与按频次升级。已还原的客户端以及成功响应、异常登录、敏感响应和已证实影响等关联信号仍按原规则研判。仅需标记网关时在 Web 容器配置 `OCULA_LOCAL_HOPS`，按实际采集节点填写 `节点ID@网关IP`。更新容器后核对「探测观察」的连接对端标记。历史待办需要单独复核。

业务访问统计排除已识别的健康检查请求和 GET、HEAD 专用健康检查路径。API 资产按接口路径分类，行为分析按请求分类。共用登录页仍是业务接口，探测请求可在行为分析的「健康检查」中查看。Web 发起 HTTP(S) 检查时默认使用 `Ocula-HealthCheck/1.0`，保留自定义 User-Agent。同步更新 Agent 后可按客户端标记区分探测。历史共用页面缺少探测标记时沿用已有分类，不按路径批量排除。

## 5. 回滚

出现迁移失败、数据不一致、密钥无法解密或大面积上报异常时，保留现场并暂停切流。先在目标机运行 `ocula_compose stop ocula`，避免双写和重复通知。

- **新库尚无需要保留的写入**　使用旧机原镜像、原配置和未升级的源库恢复服务，确认健康后把入口切回并恢复采集。核对已发送的通知，避免重发。
- **新库已有新增写入**　保持维护状态，先备份新库，记录切换后的数据和通知差异。完成对账、回补或确认可接受的数据损失后再恢复旧机。不得直接用旧快照覆盖新库。
- **原机原地升级**　若旧应用与新表结构不兼容，把升级前备份恢复到独立空库，再用旧镜像连接该库。保留原库、备份和密钥直至验收结束。

### 网络会话中的本机公网映射

Web 按节点和实际观测到的网卡地址匹配独享公网 IP。部署时可在采集主机运行以下命令，替换网卡名和节点 ID。脚本只读取输入的网卡清单和本地 cloud-init 实例信息，不访问云元数据接口。

```bash
ip -j -4 addr show dev eth0 | python3 deploy/network/node-address.py AGENT_ID
```

本地清单缺少公网地址时，核实独享绑定后可在命令末尾追加 `--dedicated-ip 公网IPv4`。把输出的 `节点ID=内网IP=公网IP` 写入 Web 容器的 `OCULA_NODE_IP_MAP` 环境变量，多条用英文逗号分隔。只更新 Web，地址变更或解绑时同步调整。不要填写共享 NAT、CDN、反向代理或负载均衡的 IP。未配置或冲突时仅展示观测到的地址。
