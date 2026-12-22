# IP 封禁

默认关闭。升级 Web 和数据库不会改动入口。管理员在「安全分析 → IP 封禁」查看同一站点、同一公网 IP 最近 5 分钟至少 10 次 SQL 注入命中的候选。内置检测和关联到访问的 CRS 942 系列按访问 ID 去重。仅有外部摘要、无法核实来源的记录不参与判定。命中仅表明疑似尝试，请先核对业务、共享出口及误报。

可以选 15 分钟、1 小时或 24 小时，人工确认后才下发。提前解封或加入站点白名单会撤销该地址的封禁。白名单仅豁免本模块，移除后不会自动恢复旧封禁。操作留审计，单站最多 500 条有效策略。

## 统一 Agent 接入

使用 Linux、systemd、主机 Nginx 和统一 Agent。防火墙能力检查及分层回执需要 0.5.12 或更新版本。先更新 Web 并执行数据库迁移，再升级 Agent。Agent 使用现有的 HTTPS 控制台地址（含部署子路径）、系统信任的 CA 和节点凭据。无需另装 Python 服务、配置第二个 Token 或开放网络监听端口。仅在本机配置并经管理员授权的站点同步。保护地址由入口本机决定。

已有独立入口可继续使用。迁移时先解除旧封禁并确认同步，停掉该站点的旧定时器（例如 `sudo systemctl disable --now ocula-guard@shop.timer`），等旧进程退出和短期规则失效。不要同时运行两个写入端。首次授权统一 Agent 将撤销该站点的旧凭据。白名单保留。

### 1. 在各入口准备配置

在仓库 deploy/guard 或镜像 /app/deploy/guard 目录取文件。示例使用配置名 shop，多站点时同步替换文件名、目录、表名及模板内的 shop。配置名以小写字母开头，仅含小写字母、数字和下划线，最多 24 个字符。保持控制台和主机时钟同步。

```sh
sudo install -d -m 0755 /opt/ocula-guard
sudo install -m 0644 slot.conf shop.conf /opt/ocula-guard/
sudo install -d -m 0700 /etc/ocula/guard
sudo test -e /etc/ocula/guard/shop.json || sudo install -m 0600 /dev/null /etc/ocula/guard/shop.json
sudoedit /etc/ocula/guard/shop.json
```

文件由 root 所有，权限 0600。host 与资产域名完全一致。protect 必填，替换为实际运维出口、主机、可信代理及监控 IP 或 CIDR。本地受保护地址优先于 Web 策略。只填写以下三个字段。

```json
{
  "host": "shop.example.org",
  "protect": ["192.0.2.8", "2001:db8:1::/48"],
  "firewall": false
}
```

### 2. 接入 Nginx

在 Nginx 的 http 块内引入一次 slot.conf。在目标站点 server 块的其他 return 或 rewrite 前引入 shop.conf。只在该站点关闭文件缓存，防止缓存旧判断。确保 worker 能读取 /run/ocula-guard/shop。代理后方须先配置[可信代理及真实地址](https://nginx.org/en/docs/http/ngx_http_realip_module.html)，核实 $remote_addr 与平台来源一致，不能信任任意客户端转发头。

```nginx
# http 块内
include /opt/ocula-guard/slot.conf;

# 仅目标 server 块内
open_file_cache off;
include /opt/ocula-guard/shop.conf;
```

首次接入检查配置并平滑重载。后续策略通过 [map](https://nginx.org/en/docs/http/ngx_http_map_module.html) 和 [文件判断](https://nginx.org/en/docs/http/ngx_http_rewrite_module.html) 返回 403，无需逐次重载。

```sh
sudo nginx -t && sudo systemctl reload nginx
```

### 3. 可选的防火墙联动

仅用于客户端直连、目标 IP 和端口专属、本机 INPUT 链接收的站点。共享地址、CDN、代理、容器端口转发场景保留 Nginx 模式。防火墙按目标 IP 和 TCP 端口丢包，不能区分同一地址和端口上的虚拟主机。不要纳入 SSH 或管理端口。

[nftables](https://netfilter.org/projects/nftables/) 依赖 Linux 内核和本机 nft 工具。相同发行版也可能因内核配置、容器权限或转发路径而表现不同。macOS 下载包不提供此功能，当前统一模式不支持 Windows。使用 [UFW](https://documentation.ubuntu.com/security/security-features/network/firewall/nftables/)、[firewalld](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/pdf/configuring_firewalls_and_packet_filters/red_hat_enterprise_linux-9-configuring_firewalls_and_packet_filters-en-us.pdf) 或 [Docker 桥接转发](https://docs.docker.com/engine/network/firewall-nftables/) 时，建议保留 Nginx 单层模式。不要为了接入停用现有防火墙。

确认 nft 程序由 root 所有、可执行且组和其他用户均不可写。执行组件依次检查 /usr/sbin、/sbin、/usr/bin、/bin。确认 inet ocula_shop 表名尚未使用。复制 shop.nft 到本机配置目录，将示例 IPv4、IPv6 目标和端口改为实际值，删除未使用协议族的匹配行，保留两个集合。先检查再首次加载，按现有防火墙的持久化方式在开机时恢复这张独立表。不要清空全局规则。

```sh
sudo nft -c -f /etc/ocula/guard/shop.nft
sudo nft -f /etc/ocula/guard/shop.nft
sudo nft list table inet ocula_shop
```

使用同一个 Agent 二进制的独立执行模式，确认 /usr/local/bin/ocula-agent-unified 已更新。只有按需启动的本机处理进程需要 CAP_NET_ADMIN。通过 [systemd socket](https://www.freedesktop.org/software/systemd/man/latest/systemd.socket.html) 接收仅 root 可访问的本地连接。仅更新对应站点的 deny4 和 deny6 两个专用集合，勿与其他规则共用。

```sh
sudo install -m 0644 ocula-guard-nft.socket ocula-guard-nft@.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now ocula-guard-nft.socket
```

将本站 shop.json 的 firewall 设为 true。仅 Nginx 模式跳过本节。

### 4. 启用并授权

在 guard.conf.example 中核对本机配置名。多个站点用逗号分隔，如 shop,orders。已有覆盖文件时合并配置，保留原站点。仅在初次接入或变更本机配置时重启统一 Agent，会短暂中断本站采集。

```sh
sudo install -d -m 0755 /etc/systemd/system/ocula-agent-unified.service.d
sudo install -m 0644 guard.conf.example /etc/systemd/system/ocula-agent-unified.service.d/guard.conf
sudo systemctl daemon-reload
sudo systemctl restart ocula-agent-unified.service
sudo journalctl -u ocula-agent-unified.service -n 10
```

管理员在「安全分析 → IP 封禁」输入域名并选择统一 Agent，点击「授权节点」。每个站点可授权多个节点，共用本站策略。请在全部节点确认同步后操作。双层封禁要求来源直连且所有节点都启用了防火墙。已有封禁时先解封再添加节点。

## 验证与撤回

首次接入、空闲时约每分钟及更新防火墙规则前，执行组件通过 [nft -c](https://netfilter.org/projects/nftables/manpage.html) 校验本站 ingress 链、源地址丢弃规则和两个带超时的集合。检查通过仅说明可以操作规则，仍需确认流量经过该链，目标地址和端口匹配，Nginx 能识别真实来源。

出现「仅 Nginx 已同步」时，先看具体节点的提示。检查本机 socket、nft 程序、网络管理权限及本站规则表。Agent 不会自动安装软件、切换防火墙或改变其他服务的规则。已有双层策略保留，执行组件恢复后自动重试尚未到期的封禁。所有节点确认 Nginx 策略后仍可新增 Nginx 封禁，双层封禁需所有节点可用且已确认完整策略。旧的防火墙条目在失去续期后最多仍可能生效约 30 秒。

执行端约每 5 秒主动拉取，下一轮回传执行结果。「已同步」表示执行端已写入策略，仍需核对站点配置、访问日志及集合。若一直等待确认，检查本地保护名单、配置权限、证书、执行端日志及 nft 表。单层写入成功而另一层失败时可能部分生效。请在隔离测试站点验证正常访问、限制、解封和其他站点不受影响，再接入生产。

Nginx 按 10 秒时间片到期，最多延后约 10 秒。防火墙使用[集合元素超时](https://wiki.nftables.org/wiki-nftables/index.php/Element_timeouts)。失联后两层均在最后一次写入起约 30 秒内放行，重连会重新应用尚未到期的策略。

撤回单节点时点击「撤销授权」，其他节点继续同步。全站停用时先解封、确认同步，再撤销各节点授权。从本机覆盖文件移除对应配置名，重新加载 systemd 并重启该 Agent。移除对应站点的 Nginx include 并检查、平滑重载。仅在确认该站点独占时移除其防火墙表和持久化配置。仅当本机没有其他站点使用防火墙联动时停用 ocula-guard-nft.socket。
