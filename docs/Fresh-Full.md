# 在独立新环境部署 Ocula 完整版

只分发程序、公开规则和离线引擎包。新平台使用独立数据库、管理员、设备密钥、证据密钥、证书和引擎身份。不读取来源服务器的配置、备份、数据库、SSH 私钥、探针 Token 或采集断点。已有业务、基线、历史研判、授权范围、通知和第三方账号不随包复制。

## 在新服务器上安装

使用全新的 Linux x86_64 主机。准备本机 Docker Engine、Compose 2.24.4+、systemd、Python 3.8+、curl、OpenSSL 及本机 SSH Ed25519 主机公钥。预留镜像、解压及数据库增长空间。准备解析到本机的小写域名或固定 IPv4，空出 TCP 443、3443 和本机 3200。仅向受信任的管理网络开放 443，向授权探针开放 3443。

先从可信发布方独立核对压缩包 SHA-256，使用全新目录解压。将下方示例域名替换成新平台地址，不带协议、端口或路径。

```bash
sha256sum -c ocula-full-linux-amd64.tar.gz.sha256
tar -xzf ocula-full-linux-amd64.tar.gz
cd ocula-full-linux-amd64
sha256sum -c SHA256SUMS --quiet
sudo bash install.sh --full monitor.example.org
```

默认安装到 `/opt/ocula`，被动引擎位于 `/opt/ocula-passive`。需要本机独立日志发现服务可加 `--with-logs`。若另装统一探针，避免重复采集同一日志。安装失败先核对报错、磁盘空间和服务状态，再在原安装包目录以相同参数重试，勿删除数据库、证书或重置环境文件。

访问 `https://monitor.example.org`。在服务器私密终端执行 `sudo grep '^OCULA_ADMIN_PASSWORD=' /opt/ocula/.env` 查看初始密码，账号为 admin。校验指纹后向管理端分发 `agent-tls/public/bundle.pem` 以信任新平台。探针使用本平台签发的安装包和 3443 入口。切勿分发整个安装目录、私钥或 .env。

## 安装后去哪里配置

管理员登录后点右上角书本图标，打开 **操作指南 → 接入业务**。相同步骤见随包的 [Guide.md](Guide.md)。两份手册也保存在安装目录的 `full/` 下。下文以默认目录 `/opt/ocula` 为例，使用 `--dir` 时替换为实际目录。

### 先跑通一个业务

| 步骤 | 配置位置 | 验收方法 |
| --- | --- | --- |
| 登记业务 | 资产中心 → 业务系统 → 新建业务系统。填写真实域名、端口和路径前缀。 | 确认业务归属规则覆盖要检查的请求。 |
| 注册探针 | 系统设置 → Agent 管理 → 部署与维护 → 一次性安装码。每台主机单独生成，到「安装包下载」获取程序。 | 在「节点与健康」确认在线且心跳持续更新。 |
| 选择日志源 | 在「节点与健康 → 采集设置」启用访问日志并保存，再到「Agent 管理 → 日志源」验证并确认文件。 | 正常访问一次接口，在「资产中心 → API 资产」核对业务、路径、时间和状态码。 |
| 主机监控（按需） | SSH 方式在「资产中心 → 主机设备 → 添加设备」核对指纹并填写凭据。统一探针方式在「采集设置」开启「主机监控」。 | 在主机详情查看最新指标。阈值在「事件中心 → 告警明细 → 主机阈值」设置。 |
| 服务可用性（按需） | 资产中心 → 服务监控 → 添加监控。选择已登记的 API 资产或主机设备，设置检查协议和目标。 | 保存后查看最近检查时间、状态及响应耗时。 |

### 按需开启流量与检测

安装程序已验证 HTTPS、探针入口鉴权、各平台探针包，以及 CrowdSec、Sigma、CRS、ZAP 和离线 Suricata 的样本和上报鉴权。用 `systemctl status ocula-passive.timer` 和「系统设置 → 检测引擎」复核。以下采集范围需在新环境单独授权。

| 功能 | 操作位置与步骤 |
| --- | --- |
| Linux 旁路 | 系统设置 → Agent 管理 → 部署与维护 → SSH 在线部署 Agent。选择统一 Agent，填写监听网卡和业务端口。已安装的标准节点在探针主机 `/etc/ocula/agent-unified.json` 调整 `iface` 和 `ports`，重启对应服务。到「节点与健康 → 采集设置」启用 HTTP 旁路采集并查看「HTTP 端口管理」。 |
| Windows 旁路 | 系统设置 → Agent 管理 → 安装包下载 → Windows HTTP 旁路 · Npcap 驱动 → 安装、网卡配置与验证。在 Windows 主机按指引安装驱动、修改 `%ProgramFiles%\OculaWindows\config.json` 并重启 OculaWindows。等下一次心跳后在「采集设置」开启 HTTP 旁路采集。仅采集 IIS 日志可跳过。 |
| CRS / ZAP 过滤报文 | 在能看到解密后 HTTP 的授权节点进入「采集设置 → 报文上报 → 过滤报文上报」，选择授权业务和路径前缀。保存后核对最近上报时间，未列出业务时先核对业务归属规则。 |
| 实时 Suricata | 系统设置 → 检测引擎 → 检测引擎管理。选网关，核对 SSH 指纹，点「连接并检查环境」，勾选「Suricata · 实时」。填写网卡、业务 IPv4、TCP 端口、授权域名及路径前缀，点「安装所选引擎」，核对运行状态。 |
| Linux YARA | 在探针「采集设置」开启主机监控和主机入侵检测。在对应 systemd 服务的 `[Service]` 段设置 `Environment=OCULA_EXECUTABLE_INTEL=1`。在探针主机的 `/opt/ocula-intel/` 部署可信的 `yara` 程序以及安装包 `full/ocula.yar` 规则，限制为服务账号只读，程序需可执行。重载 systemd 并重启探针，在「系统设置 → 检测引擎 → 规则与情报更新 → 主机文件检查」查看回执。 |
| 情报和漏洞库 | 系统设置 → 检测引擎 → 规则与情报更新 → 恶意软件与访问情报。输入本环境的 abuse.ch Auth-Key，点「加密保存并同步」。同页「漏洞库同步」可立即同步。逐项核对最近成功时间。断网时需要另配可用镜像或离线数据。 |
| IP 封禁 | 在控制台服务器的空目录执行 `sudo docker cp ocula-web:/app/deploy/guard ./guard` 获取模板。按 `guard/README.md` 的「统一 Agent 接入」在 Linux 网关配置 `/etc/ocula/guard/站点名.json` 和 Nginx，先保护运维出口、代理和监控地址。再在「安全分析 → IP 封禁」核对域名、入口和白名单，按站点授权统一 Agent。 |

### 服务器配置和通知

**控制台服务器**。在私密终端用 `sudoedit /opt/ocula/.env` 编辑配置。保留安装时生成的密钥，已有变量在原行修改，缺少的变量按每行一个 `名称=值` 追加。不要把密钥、授权码或 Webhook 贴进日志。

| 用途 | 在 .env 中设置 |
| --- | --- |
| SMTP 发信 | `SMTP_HOST`、`SMTP_PORT`、`SMTP_SECURE`、`SMTP_FROM_EMAIL`、`SMTP_FROM_NAME`。需认证时同时配置 `SMTP_USER` 和 `SMTP_PASSWORD`。常用 465 配 `true`，587 配 `false` 并要求 STARTTLS。 |
| 管理员业务事件邮件 | `OCULA_ADMIN_EMAIL` 填管理员收件地址。 |
| 业务事件群通知 | `OCULA_INCIDENT_CHANNEL` 填 `wecom`、`dingtalk` 或 `feishu`，`OCULA_INCIDENT_WEBHOOK` 填对应机器人的 HTTPS 地址。 |
| NVD 查询密钥（可选） | `NVD_API_KEY`。abuse.ch 密钥可在上述控制台页面单独保存。 |
| 额外监控目标（可选） | `OCULA_MONITOR_HOSTS` 填已获授权的主机名或 IPv4，多个目标用英文逗号分隔。 |
| 内网与公网映射（可选） | `OCULA_INTERNAL_IPS` 补充本环境的内网 IP 或 CIDR。`OCULA_NODE_IP_MAP` 按 `节点ID=内网IP=独占公网IP` 登记已核实的一对一映射，不能使用共享出口。多项用英文逗号分隔。 |
| 代理与本机跳点（可选） | `OCULA_TRUSTED_PROXY_HOPS` 只登记核实会清洗转发头的可信代理。`OCULA_LOCAL_HOPS` 用于标记本机中转地址。均按 `节点ID@IP` 填写，多项用英文逗号分隔。 |
| 特殊上报授权（可选） | `OCULA_OPERATIONS_AGENT_IDS` 允许指定节点上报已绑定业务的变更与调用记录。`OCULA_ATTACK_AUDIT_AGENT_IDS` 指定可信攻击审计来源。均只填本环境已核实的节点 ID，用英文逗号分隔，普通采集留空。 |

修改 `.env` 后，在安装目录执行以下命令使配置生效。仅在界面修改收件人时无需重建容器。

```bash
sudo sh -c 'cd /opt/ocula && docker compose -p ocula --env-file .env -f docker-compose.prod.yml -f docker-compose.agent-tls.yml -f full/compose.yml up -d --wait'
```

**控制台页面**。以下两类邮件的收件人分开设置。

- 主机和 API 告警在「事件中心 → 告警明细 → 邮件告警」。确认显示「SMTP 已配置」，勾选「启用邮件告警」，填写收件邮箱、选择类型并保存。仅发送启用后的新告警。
- 业务事件在「系统设置 → 账号与权限」新增或编辑成员，填写「通知邮箱」并核对业务授权。到「事件中心 → 业务事件」打开对应事件，核对邮件或群通知投递结果。

证书到期前在安装目录执行 `sudo bash agent-tls.sh renew` 并重载 agent-tls 服务。

## 生成新的安装包

在可信构建机的仓库根目录运行 `bash deploy/package-full.sh`。需要 Git、rsync、OpenSSL、Docker Buildx 及 amd64 构建环境。将与 web/src/lib/engine-catalog.json 匹配的 runtime、zap、suricata、live 四个 .tgz 放在 deploy/engines/packages 下，缺包或摘要不符则停止。输出位于 deploy/dist。只交付完整包和校验文件，勿直接复制生产工作目录。

构建机还需 Python 3.8+。如果持有 `c2273e0` 登记的单端口 live.tgz，可运行 `bash deploy/package-full.sh --rebuild-live`。仅在旧包摘要匹配时复用其 Suricata 8.0.8 程序和规则，测试并编译仓库当前多端口转发器，生成本发行版的独立摘要清单。旧包和仓库清单保持原样。

完整包的 Web 和探针不启用旧站点的专属误报例外。为兼容后续标准升级，原始 Prisma 迁移文件保持不变，历史数据修正脚本中仍有站点名称和路径常量。空库没有对应记录可供修改。
