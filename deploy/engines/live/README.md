# Suricata 旁路检测

每台授权业务机单独运行两个进程。ocula-ids 使用 AF_PACKET 读取本机指定 TCP 端口的双向流量副本，ocula-ids-send 将符合授权范围的告警摘要推送到控制台。原有 Ocula Agent 独立运行。

## 数据范围

- 检测在端口级进行。传感器能看到端口上的原始流量，不能解密 TLS。没有启用 IPS、流量转发、全包存储或文件提取。不改变混杂模式或网卡卸载设置。使用内核给出的逐包校验状态，避免把尚未由网卡计算校验和的副本当作坏包。网卡合并、连接复用、流量突发和资源限制都可能导致漏检。
- 本机通过 Unix 数据报传递 EVE 告警和统计。接收器只上报本地地址和端口匹配、可识别 HTTP 主机和授权路径的告警。过滤原因按事件单选，包括地址、端口、HTTP 信息缺失、域名、路径、无效告警和低优先级 Go 客户端识别（ET SID 2024897、2060251、2060252）。仅保留计数。
- 推送包含规则编号、等级、时间、去重标识、端口、授权主机、可识别的方法和状态码。排除客户端地址、路径、查询参数、请求头和正文。连接使用 HTTPS 和独立证书信任文件。
- 发送队列最多 512 条，约每 3 秒提交一批，失败最多尝试 3 次。队列满时丢弃告警摘要，不等待业务请求。在「第三方告警 → 来源记录与接入 → Suricata」或「引擎管理」查看实时检测链路。转发器使用实时引擎独立凭据每分钟更新一次最新统计，统计不写入告警，不修改最近告警时间。采集量随传感器重启清零，命中和投递量随转发器重启清零。控制台离线 PCAP 队列的 waiting 和实时进程状态独立。

- 规则中的 HOME_NET 和 HTTP_PORTS 取自实际授权地址和端口。包含回环地址时，反代两端可能使用相同 IP，因此 EXTERNAL_NET 允许任意来源。网卡上的 BPF 仍只读取配置的地址和端口，转发器仍逐条校验授权。

## 运维

在节点执行下列只读命令。日志每 10 秒左右更新一次，检查 packets、http、kernelDrops、queued、failures 和 lost 的变化。低流量时计数可能不变。

```sh
systemctl status ocula-ids ocula-ids-send
journalctl -u ocula-ids-send -n 5 --no-pager
systemctl show ocula-ids -p MemoryCurrent -p CPUQuotaPerSecUSec
```

CPUQuota 按单核计。当前传感器上限为单核的 40%，内存 1850 MiB。摘要转发上限为单核的 5%，内存 64 MiB。初次加载规则约需数十秒。CPU 配额不包含全部网卡中断和内核复制开销。高峰时同时核对业务延迟和丢包，不要为了消除抓包告警而修改生产网卡。

如需暂停这两个进程，执行 `systemctl stop ocula-ids ocula-ids-send`。如需跨重启停用，另执行 `systemctl disable ocula-ids ocula-ids-send`。无需重启原 Agent 或业务服务。

## 配置与迁移

- 没有系统 Python 3 的旧节点可在 `/opt/ocula-engine-runtime/bin/python3` 放置独立解释器和配套标准库。`/opt/ocula-engine-runtime` 应归 root 所有，权限为 0700。控制台通过 SSH 调用该解释器，无需替换系统 Python。旧版 iproute2 通过单行输出识别网卡地址。
- 在「系统设置 → 检测引擎」展开「实时采集范围」可查看上次检查的配置。连接并检查环境，勾选「Suricata · 实时」，进入「编辑采集端口」。支持添加、复制、移除，最多 32 条。保存会替换整份范围，短暂重启运行中的实时服务并校验，失败自动回滚。已停用的实时服务保持停用。离线 PCAP 检测单独启停。
- 通过运维安装脚本配置时，传入 `sensor.config.Routes`。每项明确填写 `Iface`、`Address`、`Port`、`Host` 和 `Paths`。使用网卡实际看到的后端地址、端口和反代改写后的 HTTP 路径。仅当整个后端端口专用于该业务且已获整端口授权时，才允许在该项显式设 `"Dedicated": true, "Paths": ["/"]`。加密回源流量不能按 HTTP 路径归属，需结合入口访问日志。
- 多业务部署使用本目录的新版转发器和安装脚本。升级前核对安装包是否支持 `Routes`，旧版单端口转发器无法读取此配置。配置保存在节点的 `/opt/ocula-ids/relay/config.json`，与采集过滤器配套生成。变更端口或网卡时需要同时更新采集过滤器和转发范围。新增业务后请手动补充采集范围。旧单端口部署要先升级到支持多端口的转发器，打包清单中仅对支持 Routes 的版本设置 multiPort 和 relayBase 为 true。

- 配置模板基于 Suricata 8。使用同版本基础配置运行 `python3 config.py <本机IPv4> <端口> eth0`，将结果写入隔离目录内的 /etc/suricata/suricata.yaml。网卡名须与服务单元一致。规则文件放在隔离目录内的 /etc/suricata/et.rules。上线前执行同参数的 Suricata 配置测试。
- 隔离根目录为 /opt/ocula-ids/root，包含程序及其运行库、配置和所需设备文件。传感器使用禁止登录的 ocula-ids 用户，仅保留 CAP_NET_RAW。root/run 由 ocula-send 拥有，属组 ocula-ids，权限 2750，使本机套接字只向传感器组开放写权限。
- 在本目录用 Go 1.22 或更高版本执行 `GO111MODULE=off go test` 和 `CGO_ENABLED=0 go build -trimpath -o send relay.go`。转发器以禁止登录的 ocula-send 用户运行。/opt/ocula-ids/relay 下的 send 由管理员管理，config.json 包含 Server、Base 和 Routes。Server 为控制台 HTTPS 主机，Base 为部署子路径，Routes 中的 Address 为本机业务 IPv4。Host 和 Paths 对应授权域名和路径前缀，变更时需同步更新。
- web.crt 只信任指定控制台的证书。feed 放置 Suricata 专用推送凭据，仅转发用户可读。证书或密钥更新后，在该目录以转发用户执行 `./send --check` 校验 HTTPS 和空批次鉴权，通过后重启转发器。不要将生产配置或推送凭据提交到仓库。
