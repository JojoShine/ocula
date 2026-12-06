# Ocula

Ocula 是一款面向企业与研发团队的 **API 资产倒推、敏感数据流转检测与风险事实知识图谱** 安全平台（V1）。通过零侵入旁路/代理/离线回放采集脱敏后的 HTTP 流量元数据，自动还原影子资产、API 端点与敏感数据流转链路，并基于可演进的风险规则与图谱关系输出高优先级风险事实。

## 核心架构

- **Go 采集探针 (`agent/`, 后续切片)**：支持 3 种运行模式：
  - `proxy`：正向/反向透明代理模式；
  - `mirror`：旁路流量镜像接收模式；
  - `replay`：离线 HAR / 日志回放模式。
  - 所有高敏字段在采集侧与服务端均执行不可逆掩码脱敏，**严禁保存任何明文敏感凭据或 PII 原文**。
- **Web 控制台与检测引擎 (`web/`)**：Next.js 15 App Router + TypeScript + Tailwind CSS + Prisma + PostgreSQL 16。
- **风险事实知识图谱 (`PostgreSQL`)**：通过 `Asset`、`ApiEndpoint`、`SensitiveField`、`RiskRule`、`RiskFact`、`FactEvidence`、`GraphEdge` 构建可追溯的实体与关系网络。

## 本地快速启动

### 1. 启动 PostgreSQL 16

```bash
docker compose up -d
```

PostgreSQL 默认监听 `127.0.0.1:5439`（库名 `ocula`，用户 `ocula`，密码 `ocula_dev_pass`）。

### 2. 初始化 Web 控制台与数据库

```bash
cd web
cp .env.example .env
pnpm install
npx prisma generate
npx prisma migrate deploy
pnpm db:seed
```

### 3. 运行测试与构建

```bash
cd web
npx tsc --noEmit
pnpm test
pnpm build
```

## 文档

- 产品与架构设计文档：[docs/PRD.md](./docs/PRD.md)
