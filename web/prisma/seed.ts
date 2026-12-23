import { BEHAVIOR_RULES } from "../src/lib/behavior-rules";
import { PrismaClient, type Prisma } from "@prisma/client";
import { BUILTIN_RULE_VERSION, parseLocalOverride } from "../src/lib/governance";
import { CLEARTEXT_PASSWORD_RULE } from "../src/lib/credential-evidence";

export { BUILTIN_RULE_VERSION };

export interface BuiltinRiskRuleSeed {
  code: string;
  mode?: "observe" | "enforce";
  name: string;
  description: string;
  category: string;
  severity: "critical" | "high" | "medium" | "low";
  owaspApiTag: string;
  cveId: string | null;
  inTheWild: boolean;
  enabled: boolean;
  isBuiltin: boolean;
  ruleConfigJson: Prisma.InputJsonObject;
  remediation: string;
}

export const BUILTIN_RISK_RULES: BuiltinRiskRuleSeed[] = [
  {
    code: "SIGNED_URL_LIFETIME", name: "资源签名有效期超过 24 小时",
    description: "OSS V1 按采集时的剩余时长计算，OSS V4 与 S3 按签名声明的时长计算。OSS 直传表单按签发时间和策略到期时间计算。实际访问权限另行核实。",
    remediation: "按业务需要缩短有效期，访问时重新为单个对象签发链接或上传表单。",
    category:"secret_leak", severity:"medium", owaspApiTag:"API2:2023",
    cveId:null, enabled:true, isBuiltin:true, inTheWild:false, ruleConfigJson:{},
  },
  {
    code: "SIGNED_URL_SCOPE", name: "资源签名链接授权范围待核实",
    description: "链接指向桶、列表或管理操作，或签名范围与对象存储服务不一致。尚未验证实际权限。",
    remediation: "核对签发对象、操作和签名范围，限制到业务需要的单个对象。",
    category:"secret_leak", severity:"high", owaspApiTag:"API5:2023",
    cveId:null, enabled:true, isBuiltin:true, inTheWild:false, ruleConfigJson:{},
  },
  {
    code: "CLOUD_ACCESS_SECRET", name: "响应疑似包含云访问密钥 Secret",
    description: "响应中命中非占位的云密钥 Secret 字段或含此类参数的资源地址，未尝试使用密钥。",
    remediation: "检查返回模型及签名生成逻辑，移除 Secret。确认泄露后立即停用并轮换对应密钥，复查调用审计。",
    category:"secret_leak", severity:"critical", owaspApiTag:"API3:2023",
    cveId:null, enabled:true, isBuiltin:true, inTheWild:false, ruleConfigJson:{},
  },
  ...BEHAVIOR_RULES.map(rule => ({ ...rule, mode:["BEHAVIOR_PAGED","BEHAVIOR_DOWNLOAD"].includes(rule.code)?"observe" as const:"enforce" as const, cveId: null, enabled: true, isBuiltin: true, ruleConfigJson: {} })),
  {
    code: "UNAUTH_SENSITIVE_PLAINTEXT",
    name: "敏感字段返回，鉴权待核实",
    description:
      "旁路未识别常规凭据且响应出现高敏字段。需核实网关、签名及业务授权，单凭字段匹配不能证明匿名访问。",
    category: "authentication",
    severity: "critical",
    owaspApiTag: "API2:2023",
    cveId: null,
    inTheWild: false,
    enabled: true,
    isBuiltin: true,
    ruleConfigJson: {
      requireAuthType: "none",
      minSensitivityLevel: "L3",
      directions: ["response_body"],
    },
    remediation:
      "为该接口强制启用统一身份认证与权限校验（如 Bearer Token / Session），并对响应中的高敏字段执行服务端脱敏或最小化裁剪。",
  },
  {
    code: "BULK_SENSITIVE_EXPORT",
    name: "单次响应大批量明文导出敏感数据",
    description:
      "单次响应中同类高敏值去重后至少 20 个。多列不累加，仅有字段命中次数时不判定批量导出。",
    category: "data_exposure",
    severity: "high",
    owaspApiTag: "API3:2023",
    cveId: null,
    inTheWild: false,
    enabled: true,
    isBuiltin: true,
    ruleConfigJson: {
      minBatchCount: 20,
      directions: ["response_body"],
    },
    remediation:
      "严格限制分页上限（如单页不超过 20 条）、启用导出审批与异步脱敏下载，并对高频批量查询实施速率限制与审计告警。",
  },
  {
    code: "QUERY_SENSITIVE_LEAK",
    name: "URL Query 明文传输敏感信息或凭证",
    description:
      "在 URL Query 参数中明文传递身份证、手机号、银行卡、密码、AK/SK 或 JWT 令牌，易经由浏览器历史、代理日志、Referer 泄露。",
    category: "data_exposure",
    severity: "high",
    owaspApiTag: "API3:2023",
    cveId: null,
    inTheWild: false,
    enabled: true,
    isBuiltin: true,
    ruleConfigJson: {
      directions: ["query"],
      minSensitivityLevel: "L2",
    },
    remediation:
      "将敏感参数迁移至 HTTPS 请求体（POST/PUT）或标准 Authorization 请求头中传递，并清理网关及应用访问日志中的敏感 Query 参数。",
  },
  {
    code: "SECRET_KEY_RESPONSE_LEAK",
    name: "接口响应泄露密钥、私钥或密码字段",
    description:
      "响应体中检测到云厂商 AK/SK、PEM 私钥、JWT 凭据或密码/密钥类敏感字段，可能导致基础设施接管或账号失陷。",
    category: "secret_leak",
    severity: "critical",
    owaspApiTag: "API3:2023",
    cveId: null,
    inTheWild: false,
    enabled: true,
    isBuiltin: true,
    ruleConfigJson: {
      secretDataTypes: [
        "aliyun_ak",
        "aws_ak",
        "private_key",
        "jwt",
        "password",
        "secret_key",
      ],
      directions: ["response_body"],
    },
    remediation:
      "立即从接口 DTO/序列化模型中剔除密钥与密码字段，并在确认泄露后立刻吊销与轮换受影响的 AK/SK、私钥及会话凭据。",
  },
  {
    code: "SHADOW_API_SENSITIVE_FLOW",
    name: "影子接口携带高敏数据流转",
    description:
      "未纳管接口返回高敏字段时默认进入观察。请求体仅记入字段清单，未鉴权返回、凭证泄露和批量导出由独立规则评估。",
    category: "inventory",
    severity: "high",
    owaspApiTag: "API9:2023",
    cveId: null,
    inTheWild: false,
    enabled: true,
    isBuiltin: true,
    ruleConfigJson: {
      requireShadowEndpoint: true,
      minSensitivityLevel: "L3",
    },
    remediation:
      "尽快核实接口归属团队与业务用途：若为废弃/测试接口应立即下线；若为正式接口须补录资产台账、明确负责人并纳入 API 网关统一鉴权。",
  },
  {
    code: "EXCESSIVE_PII_EXPOSURE",
    name: "过度数据暴露：单接口暴露多类高敏字段",
    description:
      "单个接口同时返回或流转 3 类及以上 L3/L4 级高敏数据类型（例如同时包含身份证、手机号、银行卡等），违背数据最小化原则。",
    category: "data_exposure",
    severity: "medium",
    owaspApiTag: "API3:2023",
    cveId: null,
    inTheWild: false,
    enabled: true,
    isBuiltin: true,
    ruleConfigJson: {
      minDistinctHighSensitiveTypes: 3,
      minSensitivityLevel: "L3",
    },
    remediation:
      "按业务场景拆分响应 DTO，仅返回前端渲染所必需的字段，对非必要高敏字段实施按需二次校验获取或服务端掩码。",
  },
  {
    code: "IDOR_TRAVERSAL_BURST",
    name: "高频不同 ID 遍历敏感接口（疑似 IDOR）",
    description:
      "60 秒内同一访问主体对含路径参数（{id}/{uuid}）的敏感接口连续遍历 30 个及以上不同对象 ID，疑似存在水平越权批量抓取。",
    category: "authorization",
    severity: "high",
    owaspApiTag: "API1:2023",
    cveId: null,
    inTheWild: false,
    enabled: true,
    isBuiltin: true,
    ruleConfigJson: {
      windowSeconds: 60,
      minDistinctIdTokens: 30,
      requirePathParam: true,
      minSensitivityLevel: "L2",
    },
    remediation:
      "在业务层严格校验当前登录主体对目标对象 ID 的归属权限（对象级授权 BOLA/IDOR 防护），使用不可预测的随机标识并对单主体遍历行为限流封禁。",
  },
  {
    code: "AUTOMATED_REDTEAM_BURST",
    name: "短时高频鉴权失败",
    description: "60 秒内同一资产上的同一来源触发 25 次及以上 HTTP 401 或 403。",
    category: "threat_detection",
    severity: "medium",
    owaspApiTag: "API4:2023",
    cveId: null,
    inTheWild: true,
    enabled: true,
    isBuiltin: true,
    ruleConfigJson: {
      windowSeconds: 60,
      minAttempts: 25,
      watchedStatusCodes: [401, 403],
    },
    remediation:
      "针对异常来源 IP/主体启用 WAF 速率限制、动态挑战或临时封禁，关闭非必要调试端点与详细报错，并核查近期认证日志是否存在撞库成功记录。",
  },
  {
    code: "WEAK_PASSWORD_LOGIN",
    name: "登录/改密请求使用常见弱口令",
    description:
      "登录、认证或修改密码请求中使用了常见 Top-100+ 弱口令，极易被撞库或暴力破解导致账号失陷。",
    category: "authentication",
    severity: "high",
    owaspApiTag: "API2:2023",
    cveId: null,
    inTheWild: true,
    enabled: true,
    isBuiltin: true,
    ruleConfigJson: {
      signalType: "weak_password",
      checkWeakPasswordDictionary: true,
    },
    remediation:
      "在注册、改密与登录环节强制执行密码复杂度策略与弱口令黑名单拦截，推动存量弱口令账号强制改密并启用多因素认证（MFA）。",
  },
  {
    code: "CLEARTEXT_BASIC_AUTH",
    name: "使用 HTTP Basic Auth 明文传输认证凭据",
    description:
      "请求使用 HTTP Basic Auth（Authorization: Basic）以可逆 Base64 编码传输账号密码，一旦经非加密链路、反向代理或网关日志记录即等同明文泄露。",
    category: "authentication",
    severity: "medium",
    owaspApiTag: "API2:2023",
    cveId: null,
    inTheWild: false,
    enabled: true,
    isBuiltin: true,
    ruleConfigJson: {
      signalType: "cleartext_basic_auth",
      authType: "basic",
    },
    remediation:
      "弃用 HTTP Basic Auth，迁移至短生命周期 OAuth2 / JWT Bearer Token 或双向 TLS 认证，并强制全站 HTTPS 与 HSTS。",
  },
  { ...CLEARTEXT_PASSWORD_RULE, cveId: null, enabled: true, isBuiltin: true, ruleConfigJson: {} },
  {
    code: "LOGIN_BRUTE_FORCE_BURST",
    name: "登录/认证接口高频爆破试探",
    description:
      "60 秒内单源对登录、认证或令牌签发接口发起 15 次及以上高频认证试探，疑似正在遭受暴力破解或撞库攻击。",
    category: "behavior_anomaly",
    severity: "high",
    owaspApiTag: "API4:2023",
    cveId: null,
    inTheWild: true,
    enabled: true,
    isBuiltin: true,
    ruleConfigJson: {
      windowSeconds: 60,
      minAttempts: 15,
      pathPattern: "(login|signin|sign-in|auth|oauth|token)",
    },
    remediation:
      "针对登录与认证接口实施按来源 IP 与账号维度的速率限制、渐进式失败锁定、验证码挑战及异常登录告警。",
  },
  {
    code: "XSS_ATTACK_DETECTED",
    name: "请求参数或内容包含跨站脚本（XSS）攻击载荷",
    description:
      "请求的 URL 参数、请求头或请求体中检测到 <script>、内联事件处理器或 javascript: 伪协议等典型跨站脚本攻击载荷。",
    category: "web_attack",
    severity: "medium",
    owaspApiTag: "OWASP-A03",
    cveId: null,
    inTheWild: false,
    enabled: true,
    isBuiltin: true,
    ruleConfigJson: {
      signalType: "xss_payload",
    },
    remediation:
      "对所有不可信输入执行严格格式校验，输出至 HTML/JS/属性上下文时强制执行上下文转义，并配置 Content-Security-Policy（CSP）响应头。",
  },
  {
    code: "XSS_REFLECTED_CONFIRMED",
    name: "反射型 XSS 实锤：攻击载荷在 200 响应中未转义原样回显",
    description:
      "请求中携带的跨站脚本（XSS）攻击载荷在 HTTP 200 响应体中未经 HTML 实体编码直接原样回显，攻击者可直接构造链接在受害者浏览器执行任意脚本。",
    category: "web_attack",
    severity: "critical",
    owaspApiTag: "OWASP-A03",
    cveId: null,
    inTheWild: true,
    enabled: true,
    isBuiltin: true,
    ruleConfigJson: {
      signalType: "xss_reflected",
      requireStatusCode: 200,
    },
    remediation:
      "立即修复响应模板对用户输入的未转义输出，统一采用安全模板引擎自动编码，API 接口强制返回 application/json 并设置 X-Content-Type-Options: nosniff 与严格 CSP。",
  },
  {
    code: "SQLI_ATTACK_DETECTED",
    name: "请求携带 SQL 注入攻击载荷",
    description:
      "请求的查询参数、请求头或请求体中检测到 UNION SELECT、永真条件、时间盲注（SLEEP/BENCHMARK）或堆叠语句等典型 SQL 注入攻击载荷。",
    category: "web_attack",
    severity: "high",
    owaspApiTag: "OWASP-A03",
    cveId: null,
    inTheWild: true,
    enabled: true,
    isBuiltin: true,
    ruleConfigJson: {
      signalType: "sqli_payload",
    },
    remediation:
      "全面采用参数化查询（PreparedStatement）或 ORM 绑定参数，严禁拼接原始用户输入构造 SQL，并按最小权限配置数据库账户。",
  },
  {
    code: "SQL_ERROR_RESPONSE_LEAK",
    name: "服务端响应泄露底层数据库 SQL 错误信息",
    description:
      "服务端响应体直接返回 MySQL、PostgreSQL、Oracle、SQLite、MSSQL 或 JDBC 等底层数据库报错信息，泄露表结构并显著降低 SQL 注入利用难度。",
    category: "info_exposure",
    severity: "high",
    owaspApiTag: "OWASP-A05",
    cveId: null,
    inTheWild: false,
    enabled: true,
    isBuiltin: true,
    ruleConfigJson: {
      signalType: "sql_error_leak",
      directions: ["response_body"],
    },
    remediation:
      "在全局异常处理器中统一捕获数据库异常，仅向客户端返回标准化错误码与脱敏提示，详细 SQL 报错仅写入服务端受控日志。",
  },
  {
    code: "PATH_TRAVERSAL_OR_LFI",
    name: "请求命中路径穿越或任意文件读取特征",
    description:
      "请求路径、查询参数或请求体中包含 ../、%2e%2e/、/etc/passwd 或 win.ini 等目录穿越与本地文件包含（LFI）攻击特征。",
    category: "web_attack",
    severity: "high",
    owaspApiTag: "OWASP-A01",
    cveId: null,
    inTheWild: true,
    enabled: true,
    isBuiltin: true,
    ruleConfigJson: {
      signalType: "path_traversal",
    },
    remediation:
      "禁止直接将用户输入拼接至文件系统路径，使用白名单文件 ID 映射并对规范化后的绝对路径校验其严格位于授权目录之内。",
  },
  {
    code: "CMD_INJECTION_OR_SSRF",
    name: "请求命中命令注入、JNDI 或云元数据 SSRF 攻击特征",
    description:
      "请求中检测到系统命令注入、Log4j/JNDI 注入（${jndi:...}）或访问 169.254.169.254 / 100.100.100.200 等云元数据接口的 SSRF 攻击特征。",
    category: "web_attack",
    severity: "critical",
    owaspApiTag: "OWASP-A10",
    cveId: null,
    inTheWild: true,
    enabled: true,
    isBuiltin: true,
    ruleConfigJson: {
      signalType: "cmd_injection_or_ssrf",
    },
    remediation:
      "避免调用系统 Shell 执行外部命令并升级存在 JNDI 漏洞的组件；对服务端出向 HTTP 请求实施目标域名/网段白名单，禁用内网与云元数据地址访问（启用 IMDSv2）。",
  },
  {
    code: "API_DOCS_REVIEW",
    name: "API 文档访问范围待核实",
    description: "Swagger UI 或 OpenAPI 文档路径返回 HTTP 200。仅凭路径或页面不能确认接口定义泄露。",
    category: "info_exposure",
    severity: "low",
    owaspApiTag: "API9:2023",
    cveId: null,
    inTheWild: false,
    enabled: true,
    isBuiltin: true,
    ruleConfigJson: { signalType: "sensitive_debug_path", requireStatusCode: 200 },
    remediation: "核对文档的预期访问范围。内部文档应对页面和接口定义同时实施访问控制，公开文档应移除内部接口及敏感示例。",
  },
  {
    code: "SENSITIVE_DEBUG_PATH_EXPOSED",
    name: "敏感配置或调试管理路径返回 200 暴露",
    description:
      "敏感配置文件或调试管理端点（如 /.env、/.git、/actuator、/phpinfo、/druid、/debug/pprof 等）返回 HTTP 200 响应，极易导致密钥泄露或后台未授权接管。",
    category: "info_exposure",
    severity: "high",
    owaspApiTag: "API9:2023",
    cveId: null,
    inTheWild: true,
    enabled: true,
    isBuiltin: true,
    ruleConfigJson: {
      signalType: "sensitive_debug_path",
      requireStatusCode: 200,
    },
    remediation:
      "在生产环境关闭 Actuator、pprof 等调试端点，在反向代理/网关层禁止访问 /.env、/.git 等敏感隐藏路径，并立即轮换可能泄露的凭据。",
  },
  {
    code: "STACK_TRACE_LEAK",
    name: "服务端响应泄露完整代码异常堆栈或框架调试页",
    description:
      "服务端响应体直接返回 Java、Python、Node.js、Go、PHP 或 Web 框架的异常调用栈与调试页面，暴露源码路径、组件版本及内部实现细节。",
    category: "info_exposure",
    severity: "medium",
    owaspApiTag: "OWASP-A05",
    cveId: null,
    inTheWild: false,
    enabled: true,
    isBuiltin: true,
    ruleConfigJson: {
      signalType: "stack_trace_leak",
      directions: ["response_body"],
    },
    remediation:
      "在生产环境中关闭框架 Debug 模式与详细错误栈输出，配置全局异常处理器返回统一的业务错误结构。",
  },
  {
    code: "ACTIVE_SENSITIVE_EXPOSURE",
    name: "主动探测发现高危敏感文件或调试后台暴露",
    description:
      "主动只读安全自查发现 /.git/config、/.env、/actuator/env、/druid、/nacos、/phpinfo.php 等高危敏感文件或调试管理后台对外可访问且内容特征匹配。",
    category: "active_exposure",
    severity: "high",
    owaspApiTag: "API9:2023",
    cveId: null,
    inTheWild: true,
    enabled: true,
    isBuiltin: true,
    ruleConfigJson: {
      profile: "exposures",
      requireNonCatchAll: true,
      requireSignatureMatch: true,
    },
    remediation:
      "立即在反向代理/网关层禁止外部访问 /.git、/.env、备份包及调试管理端点，在生产环境关闭 Actuator/Swagger/Druid/pprof 等未授权后台，并轮换可能已暴露的凭据。",
  },
  {
    code: "ACTIVE_CORS_MISCONFIG",
    name: "主动探测发现危险 CORS 任意 Origin 反射或通配符带凭据",
    description:
      "向目标发送探测 Origin 请求头后，响应头 Access-Control-Allow-Origin 原样反射任意外部域或将通配符 * 与 Access-Control-Allow-Credentials: true 同时返回，易导致跨域敏感数据窃取。",
    category: "active_misconfig",
    severity: "high",
    owaspApiTag: "OWASP-A05",
    cveId: null,
    inTheWild: false,
    enabled: true,
    isBuiltin: true,
    ruleConfigJson: {
      profile: "headers_cors",
      probeOrigin: "https://ocula-cors-probe.invalid",
    },
    remediation:
      "严格配置受信任的 CORS Origin 精确白名单，禁止动态反射未经校验的 Origin 请求头，禁止将通配符 * 与 Access-Control-Allow-Credentials: true 组合使用。",
  },
  {
    code: "ACTIVE_SECURITY_HEADERS_MISSING",
    name: "缺失关键 HTTP 安全响应头或暴露服务版本指纹",
    description:
      "响应头缺失 X-Content-Type-Options、X-Frame-Options、Content-Security-Policy、HTTPS 下的 Strict-Transport-Security 等安全加固头，或通过 Server / X-Powered-By 暴露明确组件版本号。",
    category: "active_hardening",
    severity: "low",
    owaspApiTag: "OWASP-A05",
    cveId: null,
    inTheWild: false,
    enabled: true,
    isBuiltin: true,
    ruleConfigJson: {
      profile: "headers_cors",
      requiredHeaders: [
        "x-content-type-options",
        "x-frame-options",
        "content-security-policy",
        "strict-transport-security",
      ],
    },
    remediation:
      "在网关或 Web 服务器统一补充 X-Content-Type-Options: nosniff、X-Frame-Options: DENY/SAMEORIGIN、Content-Security-Policy 及 HSTS 响应头，并隐藏 Server / X-Powered-By 版本指纹。",
  },
  {
    code: "ACTIVE_DANGEROUS_HTTP_METHOD",
    name: "开启 TRACE 等危险 HTTP 方法",
    description:
      "通过 OPTIONS 探测发现目标允许 TRACE、TRACK 等非必要危险 HTTP 方法，可能导致跨站追踪（XST）或请求头凭据泄露风险。",
    category: "active_misconfig",
    severity: "medium",
    owaspApiTag: "OWASP-A05",
    cveId: null,
    inTheWild: false,
    enabled: true,
    isBuiltin: true,
    ruleConfigJson: {
      profile: "headers_cors",
      dangerousMethods: ["TRACE", "TRACK", "PUT"],
    },
    remediation:
      "在反向代理与 Web 容器中全局禁用 TRACE、TRACK 及非业务所需的 PUT/DELETE 方法，仅放行业务必需的 HTTP 方法白名单。",
  },
  {
    code: "ACTIVE_TLS_CERT_RISK",
    name: "HTTPS 证书已过期、临期、域名不匹配或协议过旧",
    description:
      "TLS 握手检测发现目标 HTTPS 证书已过期、剩余有效期不足 30 天、证书域名与访问主机不匹配，或协商使用低于 TLSv1.2 的不安全协议版本。",
    category: "active_crypto",
    severity: "high",
    owaspApiTag: "OWASP-A02",
    cveId: null,
    inTheWild: false,
    enabled: true,
    isBuiltin: true,
    ruleConfigJson: {
      profile: "tls",
      expiryWarnDays: 30,
      minProtocol: "TLSv1.2",
    },
    remediation:
      "立即更新受信任 CA 签发的有效 HTTPS 证书并配置自动续期监控，确保 SAN 覆盖目标域名，并在负载均衡/网关层禁用 SSLv3、TLSv1.0 与 TLSv1.1，仅保留 TLSv1.2/TLSv1.3。",
  },
  {
    code: "ACTIVE_UNAUTH_API_CONFIRMED",
    name: "基于流量接口去鉴权重放实锤：未携带凭据仍返回敏感数据",
    description:
      "基于被动流量发现的 GET 接口，在主动自查中剥离全部 Authorization、Cookie 等鉴权头进行只读重放后，服务端仍返回 HTTP 200 及 L3/L4 级明文敏感数据，实锤存在未授权访问漏洞。",
    category: "active_auth",
    severity: "critical",
    owaspApiTag: "API2:2023",
    cveId: null,
    inTheWild: true,
    enabled: true,
    isBuiltin: true,
    ruleConfigJson: {
      profile: "api_reverify",
      maxEndpointsPerAsset: 15,
      minSensitivityLevel: "L3",
    },
    remediation:
      "立即为该接口补齐服务端强制鉴权与权限校验，拒绝未携带有效会话或 Token 的请求，并对响应中的高敏个人与密钥字段执行最小化脱敏。",
  },
];

export async function seedBuiltinRules(prisma: PrismaClient): Promise<number> {
  let count = 0;
  const now = new Date();

  for (const rule of BUILTIN_RISK_RULES) {
    const existing = await prisma.riskRule.findUnique({
      where: { code: rule.code },
    });

    if (!existing) {
      await prisma.riskRule.create({
        data: {
          ...rule,
          ruleVersion: BUILTIN_RULE_VERSION,
          mode: rule.mode ?? "enforce",
          baselineUpdatedAt: now,
        },
      });
      count += 1;
      continue;
    }

    const override = parseLocalOverride(existing.localOverrideJson);
    const existingConfig = existing.ruleConfigJson;
    const reviewedSuccessResponses =
      existingConfig && typeof existingConfig === "object" && !Array.isArray(existingConfig)
        ? existingConfig.reviewedSuccessResponses
        : undefined;
    const updateData: Prisma.RiskRuleUpdateInput = {
      name: rule.name,
      description: rule.description,
      category: rule.category,
      owaspApiTag: rule.owaspApiTag,
      cveId: rule.cveId,
      isBuiltin: rule.isBuiltin,
      ruleConfigJson: {
        ...rule.ruleConfigJson,
        ...(Array.isArray(reviewedSuccessResponses) ? { reviewedSuccessResponses } : {}),
      },
      ruleVersion: BUILTIN_RULE_VERSION,
      baselineUpdatedAt: now,
    };

    if (override) {
      // Strictly preserve local customizations stored in localOverrideJson
      if (override.severity === undefined) {
        updateData.severity = rule.severity;
      }
      if (override.remediation === undefined) {
        updateData.remediation = rule.remediation;
      }
      if (override.inTheWild === undefined) {
        updateData.inTheWild = rule.inTheWild;
      }
      // Never overwrite enabled / mode when localOverrideJson is present
    } else {
      updateData.severity = rule.severity;
      updateData.inTheWild = rule.inTheWild;
      updateData.remediation = rule.remediation;
    }

    await prisma.riskRule.update({
      where: { id: existing.id },
      data: updateData,
    });
    count += 1;
  }
  return count;
}

async function main() {
  const prisma = new PrismaClient();
  try {
    const count = await seedBuiltinRules(prisma);
    console.log(`[ocula:seed] Upserted ${count} built-in risk rules.`);
  } finally {
    await prisma.$disconnect();
  }
}

const isDirectRun =
  typeof process !== "undefined" &&
  process.argv[1] !== undefined &&
  (process.argv[1].endsWith("seed.ts") || process.argv[1].endsWith("seed.js"));

if (isDirectRun) {
  main().catch((err) => {
    console.error("[ocula:seed] Failed:", err);
    process.exit(1);
  });
}
