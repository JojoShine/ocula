# Ocula 被动检测

Web 和 Agent 可以独立升级。汇总和离线任务在 Web 所在服务器运行。实时 Suricata 在授权的业务节点旁路运行，仅读取流量副本，不对业务地址发请求。Web 在「第三方告警」中展示推送结果。最近接收时间只在收到告警时更新。没有告警时请看任务状态。

## 规则与情报更新

在「系统设置 → 检测引擎 → 规则与情报更新」配置一把 abuse.ch Auth-Key。密钥使用当前站点的设备密钥加密保存，也可由 Web 的 `OCULA_ABUSECH_KEY` 提供。不要把密钥写进镜像、命令行或仓库。迁移站点时需要保留设备密钥，或在新环境重新配置订阅。

Web 每小时拉取 MalwareBazaar 近期 SHA-256、ThreatFox 近一天置信度至少 75 的指标及 URLhaus 近期导出中在线的主机。只在本地匹配运行程序和外联记录。主机命中无法证明访问了具体 URL 或已经感染。更新失败保留原索引，回滚后暂停该来源。离线导入校验文件的 SHA-256，文件示例为 `{"source":"urlhaus","indicators":[{"kind":"domain","value":"test.example"}]}`。第三方引擎和 YARA Forge 仅检查上游版本，规则包需人工核对和部署。

Linux 统一 Agent 需同时开启主机和安全采集并设置 `OCULA_EXECUTABLE_INTEL=1`。可选 YARA 可执行文件和本仓库的 `ocula.yar` 应由管理员安装在只读的 `/opt/ocula-intel/`，依赖可放在其 `lib/`。更新本机规则后重启 Agent 以清空扫描缓存。跨用户读取可能需要高权限 `CAP_SYS_PTRACE`，默认不授予。即使限制了调试系统调用，该能力仍会扩大对 /proc 的访问。

Agent 0.5.34 按设备号、inode 和文件状态变更时间复用内存缓存。每次只检查正在运行的可执行文件，最多上报 160 个不同文件。未启用 YARA 时仅计算 SHA-256。

- 32 MiB 以内每轮最多新读 24 个文件、合计 96 MiB。超过 32 MiB 的文件单独串行处理，每批最多 3 个、合计 512 MiB，超过 512 MiB 的单个文件跳过。
- 大文件哈希读取按 512 KiB 分块，速率上限约 16 MiB/s。YARA 独立低优先级执行，有 ionice 时请求空闲 I/O 优先级。上述速率只适用于哈希读取。
- 当 Linux PSI 的 10 秒平均等待比例达到 CPU 20%、I/O 5% 或内存 1%，或可用内存小于文件大小加 512 MiB 时，暂缓大文件扫描。只使用内核可提供的指标。积压时批次间隔 10 秒，完成或因压力暂缓时等待 2 分钟。上报中的跳过数包含等待下一批的文件。

## 检测范围

| 来源 | 输入 | 边界 |
| --- | --- | --- |
| CrowdSec | 带来源地址的访问摘要 | 按主机和来源在单个时间窗内匿名分组，加载 HTTP 探测及认证失败场景。禁用中央上报，不执行封禁 |
| Sigma | 访问摘要 | pySigma 将 policies.yml 的两条本地策略编译为 SQLite 查询，检查异常方法成功及同接口重复网关错误。未加载全量 SigmaHQ |
| OWASP CRS | 过滤后的请求和响应，或经审核的 HAR | ModSecurity DetectionOnly。过滤后的报文只保留内容相关的规则结果 |
| ZAP | 同上 | 只导入已有响应并运行被动规则。过滤后的报文只接收指定规则编号，不根据缺失的安全头或 TLS 状态告警 |
| Suricata | 节点指定端口的实时流量，或管理员提供的离线 PCAP | ET Open 规则。实时运行见 [节点部署与验证](live/README.md)，离线任务的 waiting 仅表示没有文件 |

访问摘要按 UTC 每 5 分钟一批，延迟 1 分钟，每批最多 5000 条。批次边界可能拆分连续行为。HTTP 队列与访问摘要各自运行。Web 的临时队列只保留过滤结果，重启会丢失未处理批次。运行时清理超过 10 分钟的队列文件。告警需人工复核后关联风险。

## 启用条件

- 在统一 Agent 的现有 HTTPS 配置上开启 riskBusinessFields，配置 passiveHttpHost 和 passiveHttpPaths。仅匹配请求主机和归属主机都一致的业务路径，按路径段匹配。修改业务范围时同步核对 Agent 配置。更新二进制前记录原文件权限和 capabilities，原样保留。原文开关仍保持关闭。
- 统一 Agent 0.4.8 起在「Agent 管理 → 节点与健康 → 采集设置」单独授权过滤报文。旧配置沿用环境变量 OCULA_PASSIVE_AGENT_IDS，首次保存后 Web 授权接管。需启用网络采集、配置保险库密钥，并且已登记相应业务主机和路径。队列使用容器内 /dev/shm/ocula-passive。不会把报文写入告警表。开启过滤检测和风险报文两项授权后，CRS 或 ZAP 在本机批次内能唯一定位到具体访问、且允许关联到风险时，Web 将经过过滤的检测副本加密保留至多 24 小时。字段和格式受采集范围限制。ZAP 同批存在多条同方法同路径请求时，不推断对应报文。第三方摘要有精确访问 ID 时可关联同次留存的风险报文或普通采样，不延长原保留期限。查看需当前授权并记录审计。
- 仅支持已解析、未截断的 HTTP。保留归一化路径、状态码、允许的请求头、响应头、结构化 JSON、表单和查询字段。排除认证头、Cookie、令牌及未获准的值。单侧正文超过 64 KiB 跳过该正文，过滤结果超过 16 KiB 跳过该条。不能还原原始字节、加密流量或任意业务字段。

## 运行与检查

安装目录为 /opt/ocula-passive，目录仅管理员可访问。src 放本目录的脚本和规则，keys 按来源保存仅推送权限的密钥文件，权限 0600。每个来源只分配一次。provision.cjs 需从 Web 容器运行，标准输出只可重定向到受保护的密钥文件。重新签发后要同步更换对应文件，勿将密钥放进镜像或仓库。

默认使用生产 Compose 中的 ocula-web、ocula-postgres 和本机回环端口 3200。部署时需核对 worker.py 中的容器名和端口，并准备以下资源。

- ocula-local:runtime 包含 Ubuntu 24.04 的 Python 3、PyYAML、libmodsecurity3t64、modsecurity-crs、CrowdSec 及其 /usr/share/crowdsec/hub。/venv 安装 pysigma 2.5.0 和 pysigma-backend-sqlite 2.3.0。
- ocula-local:jre 包含 Java 17、字体和 Python 3。zap/usr/share/zaproxy 放经校验的 ZAP 2.17.1 及其被动规则、自动化、导入和报告插件。
- ocula-local:eve 包含 Suricata 8 和 Python 3。非特权用户需能读取引擎配置及 et/et.rules。更新规则后先用离线样本核对加载情况。
- 在安装目录下准备私有 inbox 和 processed 目录。仅接收经授权、已过滤的 HAR 和 PCAP，单文件上限 32 MiB。使用唯一文件名，写完再原子移入 inbox。处理后移到 processed，由管理员按保留策略清理。

```sh
systemctl status ocula-passive.timer
systemctl show ocula-passive.service -p Result -p ActiveState
cat /opt/ocula-passive/status.json
```

checked 是最近一批输入数，alerts 是匹配数，added 是去重后新增数。waiting 表示还未处理输入。errors 非空、limited 为真、expiredFiles 增长或 queuedFiles 持续积压时，检查数据量、凭据和容器状态。暂停新增任务可停止 ocula-passive.timer。若长期停用，还需撤销对应推送凭据、关闭 Agent 过滤报文选项并清空专用队列。

### 风险报文

统一 Agent 0.4.8 起在同一位置勾选「风险原文补传」并确认业务前缀。授权前须有 HTTPS 和独立保险库密钥。业务范围变化时重新核对并保存。下述手工配置仅供旧版使用。

先部署 Web，设置独立的 `OCULA_VAULT_KEY` 和允许补传的 `OCULA_PACKET_AGENT_IDS`（节点 ID 以英文逗号分隔）。在业务系统登记主机和路径前缀，按需限定端口。统一 Agent 0.4.7 需启用网络采集、使用 HTTPS，设置 `riskBusinessFields: true`、`riskHttpPackets: true`，复用已授权的 `passiveHttpHost` 和 `passiveHttpPaths`。不要在配置中填写通配路径。

节点过滤凭据，只在收到待处置风险的证据编号后补传。证据回执 60 秒有效，限本节点使用一次。单侧 JSON 或表单正文最多 64 KiB，查询串最多 8 KiB，整对序列化上限 80 KiB。超限时可只保留一侧。只保留允许的普通头，按接口路径、方法和响应状态重建 HTTP 视图，不能用于逐字节重放。使用 AES-256-GCM 加密保存，最长 24 小时可读。管理员通过「查看脱敏报文」按需读取。关闭节点开关或移除接收端的节点授权可停止后续报文补传。

## Web 托管安装

「安全分析 → 采集与规则 → 检测引擎管理」仅限管理员。通过已核验主机指纹的 SSH 通道执行固定的部署程序。Web 不保存 SSH 登录凭据。首次安装为每个目标、引擎分配独立写入凭据。纳管已存在的 Ocula 安装不会替换已有配置和凭据。识别范围是本目录约定的安装目录、服务和文件，不接管同机的其他软件。变更前检查 Python 3.7+、systemd、root 或 sudo -n、Docker（批处理）和可用空间。

### 默认分发和自建安装包

完整镜像内置版本、架构、大小、镜像 ID 和 SHA-256，安装时优先由目标机从控制台 HTTPS 地址下载，连接失败可改由 SSH 中转。目标机校验通过后才解包。管理员上传的离线包按 1 MiB 分片传输，校验完整文件后才能使用。可通过 OCULA_ENGINE_CACHE 指定 Web 专用的持久缓存目录，目录归运行账号所有，权限 0700。不要与只读安装源共用。

制作完整镜像时将与 web/src/lib/engine-catalog.json 一致的四个 tgz 放到 deploy/engines/packages/ 再构建，避免把运行目录、密钥和证书打包。自制版本可将经过核对的 catalog.json 替换构建清单。精简镜像仅带清单，仍可从 Web 上传对应离线包。已有只读挂载的 catalog.json 优先使用，适合企业独立版本管理。

### 准备可信安装包

构建机和目标机需同架构。构建机使用上文准备的可信镜像和文件。拷贝 `versions.example.json` 为 `versions.json`，核对每项实际版本、规则数，可删去不准备分发的项。若无法核实数量请省略对应计数。先核实各组件和规则的使用与分发许可。

| 包 | 构建机输入 |
| --- | --- |
| runtime | ocula-local:runtime，供 Sigma、CrowdSec、CRS 共用 |
| zap | ocula-local:jre 和 zap/usr/share/zaproxy 下的程序、插件 |
| suricata | ocula-local:eve 和 et/et.rules |
| live | ocula-local:eve 提供同版本基础配置。ids-live/bin.tgz 仅包含相对于隔离根目录的 Suricata 可执行文件、库与静态资源，全部使用普通文件。另放 ids-live/http.rules.gz 和按 live/README.md 编译的 ids-live/relay-bin |

在项目根目录执行以下命令。输出目录必须不存在。

```bash
python3 deploy/engines/package.py /opt/ocula-passive /srv/ocula-packages versions.json
```

只将核验过的输出和公开证书 web.crt 放入分发目录。Web 挂载参数示例为 `-v /srv/ocula-packages:/run/ocula/engine-packages:ro`。确保 Web 运行用户可读取挂载内容。目录内 catalog.json 是信任依据，由运维人员维护，Web 不能通过上传替换目录。离线文件仅接受目录中已登记的摘要和字节数。上传经过代理时应允许对应文件大小和传输时间。

- 中转使用本地包，也可在可信目录对应条目设置指向受控仓库的 HTTPS 直链 url。在线模式优先使用该直链，不允许重定向。没有直链时，配置 Web 的 OCULA_ENGINE_URL（HTTPS 来源地址，不带末尾斜线或子路径）后可用短期授权从控制台下载。实时转发支持 HTTPS 443 域名、IPv4 和控制台子路径，使用系统信任链或 web.crt。仅新版 relay.go 编译的程序可在版本文件标注 relayBase 为 true。旧版仅支持有 web.crt 的 IPv4 根地址。目标机需要允许 CAP_NET_RAW 和隔离根目录设备文件。
- 批处理在本机访问 Web 和数据库容器，回传使用本机回环 HTTP 端口。首次安装控制台与数据库须已运行，单镜像部署选择相同容器名。更改所选项时保留其他来源的任务与凭据。实时传感器的升级和规则更新会重启对应服务，请先确定维护窗口。
- 更新包时重新生成并校验目录和文件，先发布新文件再原子替换目录清单。规则更新使用配套包的引擎和规则，不能导入任意脚本。失败后检查步骤日志，重新连接核对状态。中断或掉电不保证自动回滚；保留部署前的备份。已纳管的旧安装若仍用共享来源凭据，需在「第三方告警」统一维护。独立安装凭据在卸载成功后撤销。
