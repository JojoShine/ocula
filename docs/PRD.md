# Ocula V1 产品与架构需求文档 (PRD)

## 1. 背景与定位

Ocula 聚焦 API 安全与数据泄露防控，围绕“**资产自动发现 -> 敏感数据流转识别 -> 风险事实聚合与优先级排序 -> 闭环处置与复发追踪**”构建轻量级、可落地的安全控制台。

### 安全红线
- **零明文落库原则**：无论是探针上报还是服务端入库，任何证据（`FactEvidence`）中均严禁保存明文身份证号、银行卡号、手机号、密码、云厂商 AK/SK、私钥或 JWT 原文，仅保留不可逆掩码样本、字段路径与命中统计。

## 2. 系统总体架构

### 2.1 三模式 Go Agent（采集层）
1. **Proxy 模式 (`proxy`)**：部署在测试/预发/出口链路中，拦截 HTTP/HTTPS 请求与响应元数据。
2. **Mirror 模式 (`mirror`)**：接收 Nginx/Envoy/网关旁路镜像流量，对业务零阻塞。
3. **Replay 模式 (`replay`)**：解析浏览器或网关导出的 HAR 1.2 文件并批量回放至入库协议。

Agent 通过 Bearer Token（`ocula_agt_*`）鉴权，仅存储其 SHA-256 哈希于 `AgentNode.tokenHash`。

### 2.2 PostgreSQL 知识图谱与风险事实模型（存储层）
采用关系型表与显式图谱边表（`GraphEdge`）结合，兼顾事务一致性与图谱溯源能力：
- **实体节点**：
  - `Asset`：按 `host` 唯一聚合的服务/域名资产（默认状态 `shadow`）；
  - `ApiEndpoint`：按 `(assetId, method, normalizedPath)` 唯一聚合的归一化接口（默认 `isShadow: true`）；
  - `SensitiveField`：按 `(endpointId, direction, jsonPath, dataType)` 聚合的敏感字段画像（分级 `L1`~`L4`）；
  - `RiskRule`：内置与自定义风险检测规则知识库；
  - `RiskFact`：按 `(assetId, endpointId, ruleId)` 聚合的风险事实，内置综合优先级评分 `priorityScore` 与生命周期状态机（`open | confirmed | false_positive | fixed | accepted | reopened`）；
  - `FactEvidence`：已二次强制脱敏的触发证据，每条事实自动保留最近 20 条及峰值命中证据。
- **图谱关系 (`GraphEdge`)**：
  - `EXPOSES`：`Asset -> ApiEndpoint`
  - `FLOWS_DATA`：`ApiEndpoint -> SensitiveField`
  - `HAS_FACT`：`ApiEndpoint -> RiskFact`
  - `REFERENCES`：`RiskFact -> RiskRule`
  - `CALLED`：`Actor -> ApiEndpoint`
- **运维与治理**：`AgentNode`、`IngestWhitelist`、`AuditLog`。

## 3. 内置 8 条核心风险规则

| 规则编码 | 风险名称 | 严重级 | OWASP API Top 10 | 触发条件摘要 |
|---|---|---|---|---|
| `UNAUTH_SENSITIVE_PLAINTEXT` | 未鉴权接口返回高敏明文 | critical | API2:2023 | `authType = none` 且响应包含 L3/L4 敏感数据 |
| `BULK_SENSITIVE_EXPORT` | 大批量敏感数据明文导出 | high | API3:2023 | 单次响应命中的敏感记录数 ≥ 20 条 |
| `QUERY_SENSITIVE_LEAK` | URL Query 明文传输敏感信息 | high | API3:2023 | 请求 Query 参数包含敏感 PII 或凭据/令牌 |
| `SECRET_KEY_RESPONSE_LEAK` | 响应泄露密钥/私钥/密码 | critical | API3:2023 | 响应体包含 AK/SK、PEM 私钥、JWT 或密码字段明文 |
| `SHADOW_API_SENSITIVE_FLOW` | 影子接口携带高敏数据流转 | high / medium | API9:2023 | 未纳管接口涉及 L3/L4 数据流转。携带 Bearer、Basic 或 API Key 的 GET 请求返回 2xx，高敏命中仅限响应中的 1–4 条手机号且无其他安全信号时，默认降为中危。已纳管接口仍记录敏感字段并执行其他规则。 |
| `EXCESSIVE_PII_EXPOSURE` | 接口过度暴露多类高敏字段 | medium | API3:2023 | 单接口同时暴露 ≥ 3 类 L3/L4 高敏数据类型 |
| `IDOR_TRAVERSAL_BURST` | 疑似 IDOR 高频遍历攻击 | high | API1:2023 | 60 秒内同一主体对含 `{id}`/`{uuid}` 的敏感接口遍历 ≥ 30 个不同 ID 样本 |
| `AUTOMATED_REDTEAM_BURST` | 自动化红队扫描与爆破行为 | medium | API4:2023 | 短时间内对大量 404/401 路径高频探测或集中凭证试探（含 ARTEX 类工具，`inTheWild: true`） |

## 4. 风险优先级打分与复发闭环

- **综合优先级评分 (`priorityScore`, 0-100)**：综合规则基础严重级、资产暴露面（`public` / `internal`）、鉴权状态（`none` 加权）、最高敏感级别（`L4`/`L3`）、单次批量影响规模以及是否属于在野利用（`inTheWild`）。
- **复发追踪 (`fixed -> reopened`)**：已被标记为 `fixed` 的风险事实若被新流量再次命中，自动切换状态为 `reopened` 并累加 `reopenCount`，确保漏洞修复可验证、不回潮。

## 5. 本地运行说明

1. 启动 PostgreSQL：`docker compose up -d`（映射 `127.0.0.1:5439:5432`）。
2. 配置环境变量：复制 `web/.env.example` 为 `web/.env`。
3. 同步数据库并注入内置规则：
   ```bash
   cd web
   pnpm install
   npx prisma generate
   npx prisma migrate deploy
   pnpm db:seed
   ```
4. 执行类型检查、单测与生产构建：`npx tsc --noEmit && pnpm test && pnpm build`。
