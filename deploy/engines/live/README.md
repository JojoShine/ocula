# Suricata 旁路检测

每台授权业务机单独运行两个进程。ocula-ids 使用 AF_PACKET 读取本机指定 TCP 端口的双向流量副本，ocula-ids-send 将符合授权范围的告警摘要推送到控制台。原有 Ocula Agent 独立运行。

## 数据范围

- 检测在端口级进行。传感器能看到端口上的原始流量，不能解密 TLS。没有启用 IPS、流量转发、全包存储或文件提取。不改变混杂模式或网卡卸载设置。使用内核给出的逐包校验状态，避免把尚未由网卡计算校验和的副本当作坏包。网卡合并、连接复用、流量突发和资源限制都可能导致漏检。
- 本机通过 Unix 数据报传递 EVE 告警和统计。接收器只上报本地地址和端口匹配、可识别 HTTP 主机和授权路径的告警。不在范围内或缺少归属信息的事件仅增加 excluded 计数。
- 推送包含规则编号、等级、时间、去重标识、端口、授权主机、可识别的方法和状态码。排除客户端地址、路径、查询参数、请求头和正文。连接使用 HTTPS 和独立证书信任文件。
- 发送队列最多 512 条，约每 3 秒提交一批，失败最多尝试 3 次。队列满时丢弃告警摘要，不等待业务请求。在「采集与规则 → 第三方告警」查看告警。最近接收时间只反映实际入库。控制台离线 PCAP 队列的 waiting 和实时进程状态独立。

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

- 配置模板基于 Suricata 8。使用同版本基础配置运行 `python3 config.py <本机IPv4> <端口> eth0`，将结果写入隔离目录内的 /etc/suricata/suricata.yaml。网卡名须与服务单元一致。规则文件放在隔离目录内的 /etc/suricata/et.rules。上线前执行同参数的 Suricata 配置测试。
- 隔离根目录为 /opt/ocula-ids/root，包含程序及其运行库、配置和所需设备文件。传感器使用禁止登录的 ocula-ids 用户，仅保留 CAP_NET_RAW。root/run 由 ocula-send 拥有，属组 ocula-ids，权限 2750，使本机套接字只向传感器组开放写权限。
- 在本目录用 Go 1.22 或更高版本执行 `GO111MODULE=off go test` 和 `CGO_ENABLED=0 go build -trimpath -o send relay.go`。转发器以禁止登录的 ocula-send 用户运行。/opt/ocula-ids/relay 下的 send 由管理员管理，config.json 包含 Server、Address、Port、Host 和 Paths。Server 为控制台 HTTPS IPv4，Address 为本机业务 IPv4。Host 和 Paths 对应授权域名和路径前缀，变更时需同步更新。
- web.crt 只信任指定控制台的证书。feed 放置 Suricata 专用推送凭据，仅转发用户可读。证书或密钥更新后，在该目录以转发用户执行 `./send --check` 校验 HTTPS 和空批次鉴权，通过后重启转发器。不要将生产配置或推送凭据提交到仓库。
