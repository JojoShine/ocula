# Linux 跨账号进程关联

统一 Agent 0.5.3 起可以选用本机的 `ocula-flow-owner`。下载包本身不安装辅助服务，未安装时仍按 Agent 原有权限查询。仅在已经授权网络会话与进程关联的主机启用。

## 权限范围

- 主 Agent 保持原来的服务账号和能力。辅助进程独立运行，模板使用 `ocula-agent` 非登录账号、独立网络命名空间、单核 5% 和 32 MiB 内存上限。
- 只有辅助进程使用 `CAP_DAC_READ_SEARCH` 和 `CAP_SYS_PTRACE`。这两项系统能力的范围比程序实际读取的内容更广。程序与单元文件应由 root 持有，服务账号不可写。不要把这两项能力加在主 Agent 上。
- 本地 Unix 套接字权限为 0600。辅助进程核对对端 UID 和实际执行文件，仅接收套接字 inode 编号，查找对应的进程短名。未读取命令行、环境变量或报文内容。共享套接字出现名称冲突时放弃归属。
- 进程退出、连接过短或扫描超时都可能导致未知。跨账号权限不会增加 DNS 观测量。查看效果时应排除 Agent 自身的连接。

## 维护

源码位于 `agent/cmd/ocula-flow-owner`，在 agent 目录单独构建 Linux 辅助程序。随附的 socket 和 service 模板对应 systemd 219，模板中的 `ocula-agent` 是非 root 示例账号，必须与主 Agent 使用相同的非 root UID。部署前核对 socket 和 service 中的账号、组名、两个可执行文件的真实路径、配置隔离目录、能力继承设置和操作系统版本。主程序与辅助程序都要校验来源及哈希。

在控制台关闭节点的进程关联即可停止新查询。需停用跨账号能力时，在节点执行 `systemctl disable ocula-flow-owner.socket`，再执行 `systemctl stop ocula-flow-owner.socket ocula-flow-owner.service`。主 Agent 自动回到普通查询，无需重启业务服务。重新启用时只需启用并启动 socket，接到请求后按需启动辅助进程。
