# 通用探针部署与证书轮换

Windows x64 0.2.0、Linux 和 macOS 0.5.38 起，同一系统和架构的安装包可在不同站点复用。先给 Web 应用数据库迁移 `20261228073000_agent_enrollment`，再更新控制台和分发包。原 Token、旧心跳接口、SSH 升级和手动注册入口保留。无需批量重装。

## 选择接入地址

- **已受系统信任的 HTTPS**　默认沿用控制台地址。若探针使用独立入口，在 Web 环境设置 `OCULA_AGENT_SERVER=https://agent.example.org:3443/ocula`。部署子路径须与 Web 构建时一致，根路径部署去掉 `/ocula`。
- **企业 CA 或现有自签证书**　指定上述固定地址，另将公开证书目录只读挂载到 Web，在容器内设置 `OCULA_AGENT_CA_FILE=/run/ocula-public/bundle.pem`。内容为签发 CA 的公开 PEM，或与访问地址匹配的自签服务器公开证书。可选设置 `OCULA_AGENT_TLS_CERT_FILE=/run/ocula-public/server.crt`，用于展示服务证书有效期。不要挂载私钥。代理须向探针提供完整中间证书链。
- **尚无 CA 的内网**　可使用下文的可选 Compose 配置。已有反向代理的环境无需切换。不同环境分别保管 CA。

代理应覆盖客户端传来的 `X-Forwarded-Proto` 和 `X-Forwarded-Host`，只允许可信代理访问后端 HTTP 端口。若已有探针专用入口，放行 `POST /api/v1/agents/enrollment/exchange` 和 Windows 升级用的 `POST /api/v1/agents/windows-update`，保留原上报路径及 `Authorization`、`X-Ocula-Trust`、`X-Ocula-Sha256` 请求头。启用子路径时为这些路径加上前缀。禁止采集注册请求体、响应体及授权头。

## 安装与更新

在已验证的 HTTPS 控制台进入「探针管理 → 部署与维护」，为每台新主机生成安装码。在「安装包下载」核对对应架构的 SHA-256。安装文件可以离线转运，注册和心跳时需要连通本环境的 HTTPS 入口。安装码包含地址、平台、模式、随机凭据和可选的公开信任包。指纹用于检查一致性，来源必须通过可信管理渠道确认。安装码 15 分钟有效，只可兑换一次。安装后删除文件，泄露时撤销未使用的码，已注册则吊销相应节点。

- **新装 Windows**　双击通用 EXE，粘贴安装码或输入 `agent.ocula` 绝对路径，地址和证书留空。实际服务账号收到心跳回执和策略后才报告成功。
- **已有 Windows**　双击 EXE 选择「更新并验证心跳」。沿用原配置、Token、已有 ca.pem 和日志进度。先前因不信任证书而离线、且没有配置 ca.pem 的机器，可填入管理页导出的 `trust.ocula` 绝对路径。文件须与已有地址、端口和子路径完全匹配。已有手动 ca.pem 的节点继续按原方式维护。
- **已有 Linux 或 macOS**　保留已有配置和 Token。需要补充私有信任时，更新程序后在 JSON 中增加 `"trustFile": "/etc/ocula/trust.ocula"`，或在启动时附加 `--trust-file /etc/ocula/trust.ocula`。只授权管理员写入该文件。

新装 Linux 或 macOS 时，在受保护目录下执行以下命令。把对应架构的二进制重命名为 ocula-agent。统一模式仅适用 Linux，可在注册时追加 `--iface` 和 `--ports`。代理模式按需指定 `--listen 127.0.0.1:18080 --target http://127.0.0.1:8080`。

```sh
chmod 700 ./ocula-agent
chmod 600 agent.ocula
./ocula-agent --enroll-file agent.ocula --config agent.json
./ocula-agent --config agent.json
```

第一条探针命令创建权限为 0600 的新配置并验证心跳，已存在的配置不会被覆盖。后续服务只需最后一条命令。若已兑换但心跳失败，保留生成的配置，检查网络、时钟、代理和策略后重试。配置含长期 Token，勿分享。不要在命令行中直接传安装码。

## 可选的私有 HTTPS 部署

适用于全新部署。先按迁移手册准备 deploy/.env、镜像和数据目录。要求 Bash、支持 req -addext 的 OpenSSL 和支持 !override 的 Docker Compose。示例使用同一个域名，控制台使用 443，探针只需访问 3443。按网段限制两个端口的入站访问。将 `OCULA_AGENT_SERVER=https://ocula.example.org:3443` 写入 deploy/.env。若使用 IP，初始化和 URL 必须使用相同的 IP。

```sh
cd deploy
bash agent-tls.sh init ocula.example.org
docker compose -f docker-compose.prod.yml -f docker-compose.agent-tls.yml up -d
```

初始化会为当前环境生成 CA 和服务证书。安全备份 agent-tls 目录，CA 私钥仅留在受保护的签发主机。Web 仅读取 public 目录，Nginx 只读取 live 中的服务证书和私钥。浏览器对管理端的信任需通过组织批准的渠道配置，探针不会修改系统根证书库。

为签发主机设置每日续签检查。例如部署目录为 /opt/ocula/deploy 时，在具备目录和 Docker 权限的账号下配置以下 cron 任务。证书剩余不足 30 天时续签，任务失败应通知管理员。

```cron
15 3 * * * cd /opt/ocula/deploy && bash agent-tls.sh renew && docker compose -f docker-compose.prod.yml -f docker-compose.agent-tls.yml exec -T agent-tls nginx -s reload
```

## 更换 CA

同一 CA 续签服务证书时无需更新探针。更换 CA 或直接信任的自签证书时，先让新旧信任并存。以下命令在 deploy 目录执行。

1. 执行 `bash agent-tls.sh prepare`。现有 HTTPS 入口继续使用原证书。探针在已验证的心跳连接上取得双 CA 包，确认它仍可验证当前服务后持久化，下一次心跳确认指纹。
2. 刷新「部署与维护」，核对已确认数量。此计数只包含上报过证书指纹的有效节点，须另行核对未上线、旧版本、手动 ca.pem、系统信任节点和管理浏览器。旧节点需要提前通过原渠道补充新 CA。保留原服务证书与私钥用于回滚。
3. 全部就绪后执行 `bash agent-tls.sh switch --confirmed`，再执行 `docker compose -f docker-compose.prod.yml -f docker-compose.agent-tls.yml exec -T agent-tls nginx -s reload`。验证新 TLS 链、管理入口和各节点心跳。异常时恢复原服务证书和私钥并重载代理，保留双 CA 包。
4. 稳定后执行 `bash agent-tls.sh retire --confirmed`，探针通过后续心跳移除旧信任。按组织要求封存或销毁已退役的 CA 私钥。

外部 CA 由管理员按同样的顺序替换挂载目录内的公开 PEM。轮换状态保存在 Windows 服务的 state 目录，Linux 和 macOS 默认使用配置文件旁的 .trust 文件，配置了 systemd STATE_DIRECTORY 时使用该目录。确保服务账号可以写入对应目录。长期离线且错过双 CA 窗口的节点需要通过可信渠道更新本地信任文件和轮换状态，保留原 Token。
