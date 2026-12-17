# Ocula 被动检测

Web 和 Agent 可以独立升级。汇总和离线任务在 Web 所在服务器运行。实时 Suricata 在授权的业务节点旁路运行，仅读取流量副本，不对业务地址发请求。Web 在「第三方告警」中展示推送结果。最近接收时间只在收到告警时更新。没有告警时请看任务状态。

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
- Web 通过环境变量 OCULA_PASSIVE_AGENT_IDS 允许指定节点，多个 ID 用逗号隔开。需启用网络采集、配置保险库密钥，并且已登记相应业务主机和路径。队列使用容器内 /dev/shm/ocula-passive。不会把报文写入告警表。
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

先部署 Web，设置独立的 `OCULA_VAULT_KEY` 和允许补传的 `OCULA_PACKET_AGENT_IDS`（节点 ID 以英文逗号分隔）。在业务系统登记主机和路径前缀，按需限定端口。统一 Agent 0.4.7 需启用网络采集、使用 HTTPS，设置 `riskBusinessFields: true`、`riskHttpPackets: true`，复用已授权的 `passiveHttpHost` 和 `passiveHttpPaths`。不要在配置中填写通配路径。

节点过滤凭据，只在收到待处置风险的证据编号后补传。证据回执 60 秒有效，限本节点使用一次。单侧 JSON 或表单正文最多 64 KiB，查询串最多 8 KiB，整对序列化上限 80 KiB。超限时可只保留一侧。只保留允许的普通头，按接口路径、方法和响应状态重建 HTTP 视图，不能用于逐字节重放。使用 AES-256-GCM 加密保存，最长 24 小时可读。管理员通过「查看脱敏报文」按需读取。关闭节点开关或移除接收端的节点授权可停止后续报文补传。
