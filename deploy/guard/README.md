# IP 封禁

默认关闭。升级 Web 和数据库不会改动入口。管理员在「安全分析 → IP 封禁」查看同一站点、同一公网 IP 最近 5 分钟至少 10 次 SQL 注入命中的候选。内置检测和关联到访问的 CRS 942 系列按访问 ID 去重。仅有外部摘要、无法核实来源的记录不参与判定。命中仅表明疑似尝试，请先核对业务、共享出口及误报。

可以选 15 分钟、1 小时或 24 小时，人工确认后才下发。提前解封或加入站点白名单会撤销该地址的封禁。白名单仅豁免本模块，移除后不会自动恢复旧封禁。操作留审计，单站最多 500 条有效策略。

## 接入一个站点

每个资产域名配一个独立执行端。示例使用 Linux、systemd、Python 3.9+、主机 Nginx，配置名为 shop。多站点时替换文件名、目录、表名及实例名里的 shop，配置名以小写字母开头，只含小写字母、数字和下划线，最多 24 个字符。保持主机与控制台时钟同步。

1. 按常规流程更新 Web 并执行数据库迁移。在「IP 封禁」输入资产清单中的外网站点域名，生成接入凭据。凭据展示一次，60 秒后隐藏，重置会撤销旧凭据。先把运维出口、监控及上游代理列入保护范围。
2. 从仓库 deploy/guard 或镜像 /app/deploy/guard 取文件，在入口主机该目录执行下列命令。配置只在入口本机保存，权限为 root 所有、0600。不要将凭据写入命令行、代码仓库或镜像。

```sh
sudo install -d -m 0755 /opt/ocula-guard
sudo install -m 0644 sync.py slot.conf shop.conf /opt/ocula-guard/
sudo install -m 0644 ocula-guard@.service ocula-guard@.timer /etc/systemd/system/
sudo install -d -m 0700 /etc/ocula-guard
sudo test -e /etc/ocula-guard/shop.json || sudo install -m 0600 /dev/null /etc/ocula-guard/shop.json
sudoedit /etc/ocula-guard/shop.json
```

替换以下示例中的所有值。url 为控制台 HTTPS 地址，包含部署子路径。使用私有 CA 时可增加 ca 字段指定 CA 文件的绝对路径。protect 必填，写入实际受保护的单个地址或 CIDR，本地保护优先于 Web 决策。

```json
{
  "host": "shop.example.org",
  "url": "https://console.example.org/ocula",
  "token": "替换为一次展示的入口凭据",
  "protect": ["192.0.2.8", "2001:db8:1::/48"],
  "firewall": false
}
```

3. 在 Nginx 的 http 块内引入一次 slot.conf。在目标站点 server 块的其他 return 或 rewrite 前引入 shop.conf。只在该站点关闭文件缓存，防止缓存旧判断。确保 worker 能读取 /run/ocula-guard/shop。代理后方须先配置[可信代理及真实地址](https://nginx.org/en/docs/http/ngx_http_realip_module.html)，核实 $remote_addr 与平台来源一致，不能信任任意客户端转发头。

```nginx
# http 块内
include /opt/ocula-guard/slot.conf;

# 仅目标 server 块内
open_file_cache off;
include /opt/ocula-guard/shop.conf;
```

首次接入检查配置并平滑重载。后续策略通过 [map](https://nginx.org/en/docs/http/ngx_http_map_module.html) 和 [文件判断](https://nginx.org/en/docs/http/ngx_http_rewrite_module.html) 返回 403，无需逐次重载。仅用 Nginx 时可用 systemd 实例覆盖文件在 [Service] 下设置空的 CapabilityBoundingSet= 去掉网络管理能力。

```sh
sudo nginx -t && sudo systemctl reload nginx
sudo systemctl daemon-reload
sudo systemctl enable --now ocula-guard@shop.timer
sudo systemctl status ocula-guard@shop.timer
sudo journalctl -u ocula-guard@shop.service -n 10
```

## 可选的防火墙联动

仅用于客户端直连、目标 IP 和端口专属、本机 INPUT 链接收的站点。共享地址、CDN、代理、容器端口转发场景保留 Nginx 模式。防火墙按目标 IP 和 TCP 端口丢包，不能区分同一地址和端口上的虚拟主机。不要纳入 SSH 或管理端口。

确认已安装 /usr/sbin/nft，inet ocula_shop 表名尚未使用。复制 shop.nft 到本机配置目录，将示例 IPv4、IPv6 目标和端口改为实际值，删除未使用协议族的匹配行，保留两个集合。先检查再首次加载，按现有防火墙的持久化方式在开机时恢复这张独立表。不要清空全局规则。

```sh
sudo nft -c -f /etc/ocula-guard/shop.nft
sudo nft -f /etc/ocula-guard/shop.nft
sudo nft list table inet ocula_shop
```

保留执行端的 CAP_NET_ADMIN，将 shop.json 的 firewall 设为 true。执行端每轮只更新本实例专用的 deny4 和 deny6 集合，请勿混入其他规则。站点连接后，对符合直连条件的来源可选「Nginx + 防火墙」。Nginx 仅处理新请求，防火墙模式还会影响匹配范围内的存量连接。

## 验证与撤回

执行端约每 5 秒主动拉取，下一轮回传执行结果。「已同步」表示执行端已写入策略，仍需核对站点配置、访问日志及集合。若一直等待确认，检查本地保护名单、配置权限、证书、执行端日志及 nft 表。单层写入成功而另一层失败时可能部分生效。请在隔离测试站点验证正常访问、限制、解封和其他站点不受影响，再接入生产。

Nginx 按 10 秒时间片到期，最多延后约 10 秒。防火墙使用[集合元素超时](https://wiki.nftables.org/wiki-nftables/index.php/Element_timeouts)。失联后两层均在最后一次写入起约 30 秒内放行，重连会重新应用尚未到期的策略。

正常撤回时先解除各项封禁，核对已同步，移出白名单并撤销入口。紧急停用可执行 `sudo systemctl disable --now ocula-guard@shop.timer`，确认当前同步已停止并等待短期策略失效。移除对应 include 并检查、平滑重载 Nginx。仅在核实是本实例独占表后移除其持久化配置及 `inet ocula_shop` 表。
