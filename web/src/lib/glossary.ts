export type GlossaryKey =
  | "shadow_asset"
  | "shadow_api"
  | "risk_fact"
  | "priority_score"
  | "reopened"
  | "auth_none"
  | "actor_hash"
  | "path_normalize"
  | "sensitivity_level"
  | "ephemeral_plaintext"
  | "masked_evidence"
  | "idor_burst"
  | "in_the_wild"
  | "reverse_trace"
  | "whitelist"
  | "agent_modes"
  | "closure_rate"
  | "weak_password"
  | "cleartext_basic_auth"
  | "login_brute_force"
  | "xss_payload"
  | "xss_reflected"
  | "sqli_payload"
  | "sql_error_leak"
  | "path_traversal"
  | "cmd_injection_or_ssrf"
  | "sensitive_debug_path"
  | "stack_trace_leak"
  | "active_scan"
  | "scan_authorized"
  | "dual_confirmed";

export interface GlossaryEntry {
  key: GlossaryKey;
  title: string;
  summary: string;
  why: string;
}

export const GLOSSARY: Record<GlossaryKey, GlossaryEntry> = {
  shadow_asset: {
    key: "shadow_asset",
    title: "影子资产",
    summary:
      "在真实流量中被捕获到，但尚未在安全台账中登记认领的服务域名或主机。",
    why: "缺少负责人与合规基线，极易成为公网暴露与数据泄露的盲区，应尽快纳管或下线。",
  },
  shadow_api: {
    key: "shadow_api",
    title: "影子接口 / Shadow API",
    summary:
      "未出现在正式 API 文档或网关清单中，却仍在响应真实流量的隐藏接口或遗留旧版本接口。",
    why: "往往绕过了统一鉴权、限流与安全审计策略，是攻击者重点扫描和利用的突破口。",
  },
  risk_fact: {
    key: "risk_fact",
    title: "风险事实",
    summary:
      "基于真实线上流量与脱敏证据聚合生成的确定性安全问题工单，而非无依据的静态猜测。",
    why: "同一接口命中同一规则会自动聚合计数，避免告警风暴，便于按优先级推进修复闭环。",
  },
  priority_score: {
    key: "priority_score",
    title: "综合优先级分",
    summary:
      "结合规则严重度、敏感数据级别、公网暴露面、是否无鉴权、在野利用情报及命中频次计算出的 0~100 风险分。",
    why: "帮助安全与研发团队一眼识别最紧迫的 P0 隐患，避免把精力浪费在低风险噪音上。",
  },
  reopened: {
    key: "reopened",
    title: "已复发",
    summary:
      "此前已标记为「已修复」的风险事实，在后续真实流量中再次被检测到触发命中，系统自动重新打开工单。",
    why: "说明修复不彻底或代码回滚导致漏洞回归，需要立即复查变更与发布流水线。",
  },
  auth_none: {
    key: "auth_none",
    title: "无鉴权",
    summary:
      "请求中未携带 Bearer Token、API Key、Cookie 或 Basic 等身份凭证即可直接访问并返回有效数据。",
    why: "若同时暴露在公网或返回敏感字段，任何人均可直接抓取数据，属于最高危暴露面。",
  },
  actor_hash: {
    key: "actor_hash",
    title: "调用主体哈希",
    summary:
      "对请求身份凭证或来源特征做单向哈希后生成的匿名主体标识，用于追踪同一调用方行为而不保存原始凭据。",
    why: "既能在不泄露用户 Token 的前提下识别高频遍历与异常账号行为，又满足隐私合规要求。",
  },
  path_normalize: {
    key: "path_normalize",
    title: "路径参数归一化",
    summary:
      "自动将 URL 中的数字 ID、UUID 等动态段归并为统一模板（如 /api/users/{id}）。",
    why: "防止成千上万条不同 ID 的请求撑爆接口台账，确保同源接口的风险与敏感字段准确聚合。",
  },
  sensitivity_level: {
    key: "sensitivity_level",
    title: "敏感分级 L1~L4",
    summary:
      "按泄露危害程度划分为 L4（密钥/私钥/AK/明文密码）、L3（身份证/银行卡/手机号）、L2（邮箱/地址等）与 L1（一般标识）。",
    why: "L4 与 L3 属于高危核心数据，一旦在无鉴权或批量接口中明文返回，会造成直接资产损失或合规处罚。",
  },
  ephemeral_plaintext: {
    key: "ephemeral_plaintext",
    title: "加密持久化原始快照",
    summary:
      "原始请求/响应快照经 AES-256-GCM 加密后持久化存储于独立密文库，服务重启不丢失，支持可配置保留期（默认 30 天）、管理员按需解密查看与手动立即销毁。",
    why: "兼顾事后排障核验与敏感数据合规隔离：数据库仅存密文且每次解密与销毁均完整记入审计日志，不记录明文本身。",
  },
  masked_evidence: {
    key: "masked_evidence",
    title: "脱敏证据链",
    summary:
      "持久化存储的请求摘要与响应片段均已对手机号、证件号、密钥等敏感内容自动打码脱敏。",
    why: "为研发修复提供可复现、可审计的真实流量证据，同时避免安全平台自身成为新的高敏靶点。",
  },
  idor_burst: {
    key: "idor_burst",
    title: "高频 ID 遍历 / IDOR",
    summary:
      "同一调用主体在短时间内使用大量不同对象 ID 连续请求同一路径模板，疑似越权拉取他人数据。",
    why: "对应 OWASP API1 失效的对象级授权，攻击者可通过脚本批量拖库，需核查后端对象归属校验。",
  },
  in_the_wild: {
    key: "in_the_wild",
    title: "在野利用情报",
    summary:
      "标记该规则对应的风险模式或漏洞在真实互联网攻防中已有已知利用案例或自动化攻击脚本。",
    why: "具有极高的实际被攻破概率，命中的事实在综合优先级排序中会获得额外加权。",
  },
  reverse_trace: {
    key: "reverse_trace",
    title: "反向溯源",
    summary:
      "从某一类敏感数据（如身份证号、阿里云 AK）出发，在知识图谱中反向定位所有流经该数据的接口与所属资产。",
    why: "发生数据泄露排查或合规盘点时，几秒内即可摸清某类敏感数据的全部对外暴露通道。",
  },
  whitelist: {
    key: "whitelist",
    title: "白名单豁免",
    summary:
      "针对确认无风险的测试资产、特定接口、规则或字段路径配置过滤规则，后续采集时自动跳过上报。",
    why: "有效压降业务正常特性造成的重复误报，让风险看板始终保持高信噪比。",
  },
  agent_modes: {
    key: "agent_modes",
    title: "统一 Agent 与独立采集模式",
    summary:
      "统一 Agent 在 Linux 上由一个节点管理主机监控、服务与日志发现、多文件采集和可选的 HTTP 旁路采集。也可单独部署访问日志（logs）或旁路抓包（sniff）。反向代理（proxy）需要接入所选流量，支持 Linux 与 macOS。也可使用流量镜像（mirror）或离线 HAR 导入。",
    why: "Linux 可以让旁路抓包和反向代理独立同机运行。2 分钟内上报心跳的探针计为在线。",
  },
  closure_rate: {
    key: "closure_rate",
    title: "闭环处置率",
    summary:
      "已进入终态（已修复 + 风险接受 + 误报）的风险事实占历史累计总事实数的比例。",
    why: "直观衡量安全风险的消化进度；若已修复项再次出现，复发机制会自动将其重新拉回活跃状态。",
  },
  weak_password: {
    key: "weak_password",
    title: "弱口令",
    summary:
      "登录、认证或改密流量中命中常见 Top-100+ 弱口令字典，系统仅记录脱敏标记 ***（弱口令）而不保存原密码明文。",
    why: "弱口令是撞库与自动化爆破的首要突破口，极易引发高权限账号直接接管。",
  },
  cleartext_basic_auth: {
    key: "cleartext_basic_auth",
    title: "Basic 明文认证",
    summary:
      "请求使用 HTTP Basic Auth 请求头传输仅经 Base64 编码的账号密码，无防重放与过期控制。",
    why: "一旦经非加密链路或中间代理日志留存即等同明文凭据泄露，应升级为短期 Token 认证。",
  },
  login_brute_force: {
    key: "login_brute_force",
    title: "登录高频爆破",
    summary:
      "60 秒内同一来源对登录或认证令牌接口连续发起 15 次及以上高密试探请求。",
    why: "属于典型暴力破解或撞库行为，需通过限流、失败锁定与验证码及时阻断。",
  },
  xss_payload: {
    key: "xss_payload",
    title: "XSS 攻击载荷",
    summary:
      "请求参数、请求头或请求体中检测到 <script>、事件处理器或 javascript: 伪协议等跨站脚本攻击特征。",
    why: "若服务端未做严格输入校验与输出编码，可能演变为反射型或存储型 XSS 漏洞。",
  },
  xss_reflected: {
    key: "xss_reflected",
    title: "反射型 XSS 实锤",
    summary:
      "请求携带的 XSS 攻击载荷在 HTTP 200 响应体中未经 HTML 转义原样回显，已确认可被直接利用。",
    why: "攻击者可诱骗用户点击特制链接直接窃取会话凭证或执行任意前端操作，属于严重风险。",
  },
  sqli_payload: {
    key: "sqli_payload",
    title: "SQL 注入",
    summary:
      "请求中携带 UNION SELECT、永真条件、SLEEP 时间盲注或堆叠查询等典型 SQL 注入攻击载荷。",
    why: "若后端存在字符串拼接 SQL，攻击者可直接读取、篡改甚至拖库核心业务数据。",
  },
  sql_error_leak: {
    key: "sql_error_leak",
    title: "SQL 报错泄露",
    summary:
      "服务端响应体直接暴露 MySQL、PostgreSQL、Oracle、SQLite 或 JDBC 等底层数据库语法与执行错误。",
    why: "不仅暴露数据库类型与表字段结构，还常与 SQL 注入漏洞强关联。",
  },
  path_traversal: {
    key: "path_traversal",
    title: "路径穿越 / LFI",
    summary:
      "请求路径或参数中出现 ../、%2e%2e/、/etc/passwd 或 win.ini 等跨目录文件读取特征。",
    why: "若服务端未限制文件读取根目录，攻击者可读取系统口令、源码或密钥配置文件。",
  },
  cmd_injection_or_ssrf: {
    key: "cmd_injection_or_ssrf",
    title: "命令注入 / SSRF",
    summary:
      "请求命中系统命令拼接、JNDI 注入或访问 169.254.169.254 / 100.100.100.200 云元数据地址特征。",
    why: "可导致服务器远程代码执行（RCE）或窃取云主机临时 IAM 凭证，属于最高危攻击面。",
  },
  sensitive_debug_path: {
    key: "sensitive_debug_path",
    title: "敏感调试路径暴露",
    summary:
      "/.env、/.git、/actuator、/swagger、/druid、/debug/pprof 等敏感配置或调试管理端点返回 HTTP 200。",
    why: "极易直接暴露环境变量密钥、源码仓库或运行时堆转储信息，应立即在公网阻断。",
  },
  stack_trace_leak: {
    key: "stack_trace_leak",
    title: "异常堆栈泄露",
    summary:
      "服务端响应体返回完整的异常调用栈或框架 Debug 报错页。",
    why: "暴露源码目录、依赖版本与内部逻辑，为攻击者进一步构造精准利用链提供线索。",
  },
  active_scan: {
    key: "active_scan",
    title: "受控主动自查",
    summary:
      "模拟网信办与外部漏扫视角，对白名单授权资产发起低频（≤5 QPS）、纯只读的定向安全核验，所有证据脱敏落库。",
    why: "在外部通报或攻击前主动暴露敏感路径、安全头缺失、TLS 弱配置与无鉴权接口隐患。",
  },
  scan_authorized: {
    key: "scan_authorized",
    title: "主动自查授权白名单",
    summary:
      "仅显式开启授权开关的资产才允许执行手动或定时主动探测，系统底层硬拦截未授权目标。",
    why: "严格限定主动自查边界在自有合规资产内，杜绝误扫第三方或未报备生产系统。",
  },
  dual_confirmed: {
    key: "dual_confirmed",
    title: "双重实锤（流量 + 自查）",
    summary:
      "同一风险事实既在被动真实流量中被捕获，又经受控主动自查探针成功复现核验。",
    why: "误报概率极低且存在稳定可复现的暴露路径，应作为最高优先级推进修复闭环。",
  },
};

export function getGlossaryTerm(key: GlossaryKey): GlossaryEntry {
  return GLOSSARY[key];
}
