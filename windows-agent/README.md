# Ocula Windows 只读探针 0.1.0 · x64 试用版

这是独立的 Windows 服务。请先使用配套版本的 Ocula Web，旧版控制台无法识别 IIS 验证结果和 Windows 事件。每台主机单独创建一个统一 Agent Token。不要复用 Linux 节点的 Token。

## 双击安装（Windows x64）

1. 在「部署与维护 → 手动创建 Token」选择「Windows 只读探针（x64）」，为本机生成专属 Token。下载 `ocula-windows-amd64-setup.exe` 并核对控制台提供的 SHA-256。此试用包未签名，按组织的软件审批要求处理。
2. 双击 EXE，确认管理员授权。填写控制台 HTTPS 地址（保留 /ocula 等部署子路径，不加 /api/v1）和本机 Token。仅使用私有 CA 时填写受信任的本机 PEM 证书绝对路径。
3. 默认只采集主机指标。可选填一个 IIS 日志目录（别名 site1）或勾选 Windows 事件摘要。点击「一键安装」，无需解压或运行 PowerShell 脚本。
4. 安装器将探针写入 `%ProgramFiles%\OculaWindows` 并注册自动启动服务。已有同名目录或服务时不会覆盖。config.json 含明文 Token，仅允许管理员、SYSTEM 和服务身份访问，请勿分享。服务启动后请按下方「验证与权限」确认心跳。

## 手动安装（ZIP，支持多站点）

1. 解压到管理员控制的目录。用 PowerShell 的 `Get-FileHash .\ocula-windows.exe` 核对 SHA256SUMS。此试用包未签名，按组织的软件审批要求处理。
2. 在 Ocula「部署与维护 → 手动创建 Token」选择「Windows 只读探针（x64）」。编辑解压目录下的 config.example.json，把 server 改为控制台 HTTPS 根地址，保留部署子路径（例如 /ocula），不加 /api/v1。私有 CA 可放在同目录 ca.pem，仅给本探针使用。证书必须匹配访问地址。
3. 如需以下两种日志，按本机情况设置 events 和 iis。默认只采主机指标，最多可配置 8 个独立 IIS 站点目录。

```json
{
  "server": "https://console.example.com/ocula",
  "events": true,
  "iis": {
    "site1": "C:\\inetpub\\logs\\LogFiles\\W3SVC1"
  }
}
```

4. 在管理员 PowerShell 中进入解压目录，执行 `.\install.ps1`。按提示输入一次 Token。安装脚本将程序放在 `%ProgramFiles%\OculaWindows`，注册自动启动服务 OculaWindows。Token 明文存于安装目录的 config.json，目录权限限制为管理员、SYSTEM 和服务身份。勿将配置文件发给他人。

## 验证与权限

1. 服务以 `NT SERVICE\OculaWindows` 运行。安装程序只授予探针目录读取权和自身 state 目录写权限。按需由管理员授予该身份对指定 IIS 站点目录和日志文件的只读权限，以及所选事件通道的读取权。探针不会自行更改 IIS、审核策略、事件通道权限、防火墙或业务服务。
2. 在「节点与健康」检查心跳，约 30 秒一次。首次采样后再等一次心跳查看 CPU 和网速。在「主机设备」查看版本、CPU、内存、各固定盘、进程数和连接控制台的网卡。历史资源告警的磁盘统计使用系统盘。
3. 修改已安装目录中的 config.json 后，使用 `Restart-Service OculaWindows`。采集设置的开关随心跳生效。服务在线但看不到数据时，检查站点权限、证书和 Token。管理员执行 `ocula-windows.exe --check` 只做本机指标、已配置 IIS 目录和可选事件的自检，管理员能读并不代表服务身份能读。停止服务后可用 `--once` 向真实控制台发送两次心跳并按已确认配置采集，勿同时运行两个实例。

## IIS 访问日志

在「日志源」选择该节点，点击「发现日志」，选择 /iis/site1。该标识只对应 config.json 中的本机目录。日志没有 cs-host 时，在「域名与日志格式」填写固定域名，例如 app.example.com。验证通过后点击「开始采集」。首次默认从当前最新文件的末尾开始，取消勾选会从该文件开头读取。多个域名共用文件时应记录 cs-host，避免错误归属。

仅支持带 #Fields 的 W3C 格式，按名称顺序跟随 u_exYYMMDD.log 等日期命名文件。必需字段为 date、time、cs-method、cs-uri-stem、sc-status，可选 cs-host、c-ip、sc-bytes。仅上传时间、站点、方法、归一化路径、响应码、可选源 IP 和字节数。查询串、用户、Cookie、正文不上传。路径中仍可能出现业务自定义文本。请勿接入在路径中传递凭据的站点。

每个站点每轮最多 100 条，约每 2 秒一轮，适合低流量试点。只在服务器确认后保存新位置，失败按原批次重试。请保留未读完的旧文件。若进度文件所指的日志被提前删除或截断，会显示错误并停止此源。先恢复原文件或核对缺口，勿随意删除 state 或重用站点别名。

## Windows 事件

本机 events 设为 true 后，在「节点与健康 → 采集设置」打开 Windows 事件日志。主机详情显示最近 5 分钟的 Security 登录失败（事件 4625，含多种登录方式）、System 和 Application 的严重及错误事件。每个通道最多统计 256 次，展示最近 3 条的来源、事件号和时间。没有权限时提示不可读。仅保存当前窗口摘要，不上传事件正文、用户和命令行，不做事件全文归档。

## 停用

管理员 PowerShell 执行 `Stop-Service OculaWindows`，再执行 `sc.exe delete OculaWindows`。在控制台吊销该节点的凭据，核对需要保留的进度后移除安装目录和额外授权。不会影响其他节点。

## 构建与验证

独立 Go 模块，使用 Go 1.25.5 或兼容工具链。在源码目录运行 `go test ./...`、`GOOS=windows GOARCH=amd64 go vet ./...` 和 `./build.sh`。构建会在 dist 生成 ZIP、独立安装 EXE 和各自的 SHA-256。构建完成后可用 `GOOS=windows GOARCH=amd64 go vet -tags setup ./...` 检查安装器。尚需在 Windows Server 实机验证服务启动和实际日志权限。
