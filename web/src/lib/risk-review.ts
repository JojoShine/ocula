import { apiDocsPath, stackEvidence } from "./websec";
import type { IngestEvent, IngestFinding } from "./protocol";
import { KeyEvidenceSchema, type KeyEvidence } from "./protocol";

export const SHADOW_FLOW = "SHADOW_API_SENSITIVE_FLOW";
export const RESPONSE_RULES = ["SECRET_KEY_RESPONSE_LEAK", "UNAUTH_SENSITIVE_PLAINTEXT",
  "BULK_SENSITIVE_EXPORT", "EXCESSIVE_PII_EXPOSURE", SHADOW_FLOW];
export const CONFIDENCE = { high:"高可信", suspected:"疑似", watch:"待观察" };
export type RiskReview = {
  confidence: keyof typeof CONFIDENCE;
  reason: string;
  relatedRules?: string[];
  keyEvidence?: KeyEvidence;
};

function leaf(path: string) {
  return path.split(".").pop()?.replace(/[_-]/g,"").toLowerCase() ?? "";
}

// Old Agents split camelCase and classify any nonempty isPassword as a password.
// Only match the full metadata key. Never exempt nested values or other detectors.
export function passwordMetadata(path: string) {
  return /^(?:ispass|pass(?:enabled|disabled|required|status|flag|switch|isset|expired|expiresat|updatedat|changedat|retrycount|errorcount)|(?:is|has|need|needs|require|requires|enable|disable|allow|use)(?:password|pwd|passwd)|(?:password|passwd|pwd)(?:policy|policyid|enabled|disabled|required|status|flag|switch|set|isset|minlength|maxlength|length|strength|expired|expiresat|updatedat|changedat|retrycount|errorcount))$/.test(leaf(path));
}

export function isMetadataField(f: IngestFinding) {
  return (f.direction === "request_body" || f.direction === "response_body") &&
    f.dataType === "password" && passwordMetadata(f.jsonPath);
}

export function ambiguousNumber(path: string, type: string) {
  return (type === "cn_phone" || type === "bank_card") &&
    (path === "$raw" || /^(?:menuhref|url|href|link|redirecturl|timestamp|traceid|requestid|orderid|orderno|serialno)$/.test(leaf(path)));
}

// One response can describe the same subjects in several columns. Count the
// largest independently supported population, never the sum of field hits.
export function distinctResponseCount(fields: IngestFinding[],
  event: Pick<IngestEvent,"responseDistinctPhoneCount"|"responseValueHashes">, removed: number) {
  const counts = new Map<string,number>();
  for (const f of fields) counts.set(f.dataType,(counts.get(f.dataType) ?? 0)+f.matchedCount);
  if (!counts.size) return 0;
  const hashes = Math.max(0,new Set(event.responseValueHashes).size-removed);
  const phones = Math.min(counts.get("cn_phone") ?? 0,event.responseDistinctPhoneCount ?? 0);
  if (!hashes) return phones;
  if (counts.size === 1) return Math.min(hashes, counts.has("cn_phone") && event.responseDistinctPhoneCount !== undefined
    ? phones : fields.reduce((n,f)=>n+f.matchedCount,0));
  // Old collectors send a combined set of digests, without their field types.
  // Subtract the maximum other values to avoid inventing a population size.
  const total = fields.reduce((n,f)=>n+f.matchedCount,0);
  const largest = Math.max(...counts.values());
  const supported = Math.max(hashes - (total - largest), Math.ceil(hashes / counts.size));
  return Math.max(phones, Math.min(largest, supported));
}

export const QUERY_RULE = "QUERY_SENSITIVE_LEAK";
export const HEADER_RULE = "ACTIVE_SECURITY_HEADERS_MISSING";
const frontendAsset = /\.(?:[cm]?js|css|map|jsx|tsx|vue)$/i;
export const KEY_LABEL: Record<KeyEvidence,string> = {
  pem_parsed:"私钥结构完整", pem_encrypted:"加密私钥标记", pem_fragment:"疑似私钥片段",
  secret_complex:"高复杂度密钥候选", secret_possible:"疑似密钥字段", secret_weak:"密钥字段证据较弱",
};

// Weak matches must not downgrade independent credentials in the same response.
export function accessId(type:string) {
  return type==="aliyun_ak" || type==="aws_ak";
}

const idOnlyReview:RiskReview = {confidence:"watch",
  reason:"仅命中云访问密钥 ID，未见配套 Secret。签名链接信息不足时保留观察，重复次数不代表密钥数量。"};

export function keyReview(fields: IngestFinding[], path: string): RiskReview | undefined {
  if (!fields.length) return;
  if (fields.every(f=>accessId(f.dataType))) return {...idOnlyReview};
  const asset = frontendAsset.test(path);
  const has = (kind: KeyEvidence) => fields.some(f => f.keyEvidence === kind);
  if (has("pem_parsed")) return {confidence:"high", keyEvidence:"pem_parsed",
    reason:(asset ? "前端静态资源" : "响应")+"中含可解析的 PEM 私钥。Agent 已在本地解析密钥结构，未验证是否在用或具有访问权限。"};
  if (fields.some(f => !f.keyEvidence)) return;
  if (has("pem_encrypted")) return {confidence:"suspected",keyEvidence:"pem_encrypted",
    reason:"识别到完整 PEM 块及加密标记，未解密，无法确认内部密钥结构和用途。"};
  if (has("secret_complex")) return {confidence:"suspected",keyEvidence:"secret_complex",
    reason:"字段名与密钥相关，值至少 20 字节，包含多类字符且信息熵较高。需核实是否为实际凭证。"};
  if (has("secret_possible")) return {confidence:"suspected",keyEvidence:"secret_possible",
    reason:"字段名与密钥相关，值有一定复杂度，缺少可验证的密钥结构。请核对业务用途。"};
  if (has("pem_fragment")) {
    const staticOnly = asset && fields.every(f => f.jsonPath === "$raw" && f.keyEvidence === "pem_fragment");
    return {confidence:staticOnly ? "watch" : "suspected",keyEvidence:"pem_fragment",
      reason:staticOnly ? "前端静态资源仅命中私钥标记和部分内容，可能来自示例或截断。未能解析完整私钥，请核对构建产物。"
        : "命中 PEM 私钥标记和部分内容，结构未通过解析或格式暂不支持，请核对原始文件。"};
  }
  return {confidence:"watch",keyEvidence:"secret_weak",
    reason:"仅字段名像密钥，值较短、重复度高或不符合常见密钥字符格式。保留观察，需排除弱凭证。"};
}
const privateKeyReview: RiskReview = {
  confidence:"suspected",
  reason:"命中 PEM 私钥起始标记及部分内容，尚未确认密钥完整性、有效性或用途。请优先核对构建产物与密钥清单。",
};
export const VERIFIED_IMPACT = {
  credential:"有效凭证被未授权方获取", unauthorized:"未授权访问敏感数据",
  bulk:"批量数据泄露", cross_account:"越权获取他人数据",
};
export const PRACTICE_RULES = ["API_DOCS_REVIEW", HEADER_RULE, SHADOW_FLOW, "ACTIVE_DANGEROUS_HTTP_METHOD", "ACTIVE_TLS_CERT_RISK"];
export const DATA_RULES = [QUERY_RULE, "BULK_SENSITIVE_EXPORT", "EXCESSIVE_PII_EXPOSURE", "UNAUTH_SENSITIVE_PLAINTEXT",
  "BEHAVIOR_PAGED", "BEHAVIOR_DISTINCT", "BEHAVIOR_ANON"];
export const WEAK_RULE = "WEAK_PASSWORD_LOGIN";
export const REQUEST_ATTACKS = ["CMD_INJECTION_OR_SSRF","SQLI_ATTACK_DETECTED","XSS_ATTACK_DETECTED"];
export const ATTACK_RULES = [...REQUEST_ATTACKS, "LOGIN_BRUTE_FORCE_BURST", "AUTOMATED_REDTEAM_BURST"];
export const REQUEST_RULES = [...REQUEST_ATTACKS, WEAK_RULE];
export const categoryLabels = {
  vulnerabilities:"漏洞合计", confirmed:"已确认漏洞", potential:"疑似漏洞",
  data:"数据合规风险", hardening:"安全加固项", attack:"攻击尝试",
};
export type FactCategory = keyof typeof categoryLabels;
export type CategoryCounts = Record<FactCategory,number>;

export function factCategory(status:string, code:string):Exclude<FactCategory,"vulnerabilities"> {
  if (status==="confirmed") return "confirmed";
  if (PRACTICE_RULES.includes(code)) return "hardening";
  if (DATA_RULES.includes(code)) return "data";
  if (ATTACK_RULES.includes(code) || (code===WEAK_RULE && status==="observing")) return "attack";
  return "potential";
}

const attemptTitles:Record<string,string> = {
  SQLI_ATTACK_DETECTED:"疑似 SQL 注入尝试", XSS_ATTACK_DETECTED:"疑似跨站脚本尝试",
  CMD_INJECTION_OR_SSRF:"疑似命令注入或 SSRF 尝试",
};

function isObject(value:unknown):value is Record<string,unknown> {
  return !!value && typeof value==="object" && !Array.isArray(value);
}

export function passwordOutcome(status:number, snippet?:string|null) {
  if (status>=400) return "rejected";
  if (status<200 || status>=300 || !snippet) return "unknown";
  let body:unknown;
  try { body=JSON.parse(snippet); } catch { return "unknown"; }
  if (!isObject(body)) return "unknown";
  const msg = [body.msg,body.message].filter(v=>typeof v==="string").join(" ");
  if (body.success===false || body.ok===false ||
      /未知参数|失败|错误|无效|拒绝|不正确|不存在|过期|未通过|未登录|invalid|denied|fail|incorrect|unauthorized/i.test(msg)) return "rejected";
  if (body.error || ("code" in body && ![0,200,"0","200","OK","SUCCESS"].some(code=>code===body.code))) return "unknown";
  // HTTP status, business code and token-shaped keys alone cannot establish authentication.
  const success = body.success===true || body.ok===true;
  if (/^(登录成功|注册成功|密码修改成功|修改密码成功|login successful|registration successful)$/i.test(msg.trim())) return "possible";
  if (!success) return "unknown";
  const session = [body,body.data].some(obj=>isObject(obj) &&
    [obj.token,obj.accessToken,obj.access_token].some(value=>typeof value==="string" && value.trim().length>0));
  return session ? "possible" : "unknown";
}

const rejectedPassword = {title:"弱口令尝试，响应提示失败",review:{confidence:"watch",
  reason:"请求命中弱口令特征，但响应提示失败。即使 HTTP 200 也不能据此认定账号使用弱口令。"}} as const;

// Keep the request as an observation. Review the response separately, once per exchange.
export function exchangeAssessment(code:string,signals:NonNullable<IngestEvent["securitySignals"]>):RiskReview|undefined {
  const sql=code==="SQLI_ATTACK_DETECTED" || code==="SQL_ERROR_RESPONSE_LEAK";
  if (!sql && code!=="XSS_ATTACK_DETECTED" && code!=="XSS_REFLECTED_CONFIRMED") return;
  if (!signals.some(s=>s.direction==="response_body" && s.signalType===(sql?"sql_error_leak":"xss_reflected"))) return;
  const paired=signals.some(s=>["query","header","request_body"].includes(s.direction) && s.signalType===(sql?"sqli_payload":"xss_payload"));
  const request=REQUEST_ATTACKS.includes(code);
  if (request && !paired) return;
  const reason=sql
    ? (paired?"同次请求命中注入特征，响应含数据库错误。":"响应含数据库错误特征，未见配对的注入请求特征。")+"请核对错误信息泄露范围，不能证明 SQL 注入成功。"
    : (paired?"同次请求与响应均有脚本特征。":"仅有响应回显信号。")+"请核对响应类型、输出位置和编码，不能证明脚本已执行。";
  return {confidence:request?"watch":"suspected",reason};
}

export function requestAssessment(code:string,status:number,snippet?:string|null): {title:string;review:RiskReview} {
  if (code!==WEAK_RULE) return {title:attemptTitles[code] ?? "疑似攻击尝试",review:{confidence:"watch",
    reason:"请求命中攻击特征，HTTP 状态码无法证明执行成功。请结合服务端日志、响应泄露或其他独立证据核实影响。"}};
  const result=passwordOutcome(status,snippet);
  if (result==="possible") return {title:"弱口令提交后出现业务成功信号，待复核",review:{confidence:"suspected",
    reason:"响应出现业务成功信号。请核对认证审计、账号归属及二次验证结果，尚不能确认弱口令可用。"}};
  if (result==="rejected") return rejectedPassword;
  return {title:"弱口令尝试，结果未知",review:{confidence:"watch",
    reason:"仅观察到提交弱口令，缺少明确的业务成功证据。请核对认证审计，不据此认定账号使用弱口令。"}};
}

// Use the strongest field in the exchange. A request alone cannot establish who received it.
export function queryAssessment(types:string[]) {
  const phone = types.length > 0 && types.every(type=>type==="cn_phone");
  const password = types.includes("password");
  const secret = types.some(t=>["secret_key","private_key","aws_ak","aliyun_ak"].includes(t));
  const jwt = types.includes("jwt");
  const review:RiskReview = {
    confidence:phone ? "watch" : "suspected",
    reason:(password ? "URL 含密码字段，需核实是否为真实口令。" :
      secret ? "URL 含密钥特征，需核实用途与有效性。" :
      jwt ? "URL 参数符合 JWT 格式，签名、有效期和权限未验证。" :
      phone ? "URL 仅命中手机号格式。" : "URL 命中个人信息格式。") +
      "参数可能留在访问日志或浏览器历史中。仅凭请求无法证明第三方获取数据或攻击成功。",
  };
  return {
    severity:password || secret ? "medium" : "low",
    title:password ? "URL 含密码字段" : secret ? "URL 含密钥特征" : jwt ? "URL 含 JWT 格式参数" :
      phone ? "URL 含手机号格式参数" : "URL 含个人信息格式参数",
    review,
  };
}

function headerReview(metadata:unknown,observed?:Date|string):RiskReview {
  const at=observed ? new Date(observed).getTime() : NaN;
  if (!Number.isFinite(at) || Date.now()-at>7*86400000) {
    return {confidence:"suspected",reason:"超过 7 天未复检或缺少检测时间，请核对最新首页响应头。"};
  }
  const details=metadata && typeof metadata==="object" && "details" in metadata ? metadata.details : null;
  const missing=details && typeof details==="object" && "missingHeaders" in details && Array.isArray(details.missingHeaders)
    ? details.missingHeaders.filter(h=>["X-Content-Type-Options","X-Frame-Options","Content-Security-Policy","Strict-Transport-Security"].includes(h)) : [];
  const leaks=details && typeof details==="object" && "versionLeaks" in details && Array.isArray(details.versionLeaks) && details.versionLeaks.length>0;
  const summary=[missing.length ? "缺少 "+missing.join("、") : "", leaks ? "响应头包含版本信息":""].filter(Boolean);
  return summary.length ? {confidence:"high",reason:summary.join("。")+"。"} :
    {confidence:"suspected",reason:"响应头检测缺少明细，需复检。"};
}

export const springPageReason="仅命中 Spring Whitelabel 默认错误页标题，未见调用栈、源码行号或调试详情。保留记录供复核。";

// Older Agents send a clipped prefix. Never let this override stronger evidence in the same response.
export function shortSpringPage(status:number, bytes:number, signals:unknown, ...texts:(string|null|undefined)[]) {
  if (status<400 || status>599 || bytes<=0 || bytes>384 || !Array.isArray(signals) || signals.length!==1) return false;
  const [signal]=signals;
  return signal?.signalType==="stack_trace_leak" && signal.direction==="response_body" && signal.location==="$raw" &&
    /^<html><body><h1>Whitelabel Error Page<\/h1><p>This application has no explicit mapping\s*$/i.test(signal.sampleSnippet ?? "") &&
    !texts.some(text=>text && (stackEvidence(text) ||
      /<pre\b|exception|traceback|stack\s*trace|\bat\s+\S+\(|\.\w+:\d+|caused by:|debugger|source code|on line \d+/i.test(text)));
}

export function stackReview(event:IngestEvent):RiskReview {
  const texts=[event.ephemeralRaw?.responseBody,event.ephemeralRaw?.responseSnippet,event.maskedResponseSnippet,
    ...event.securitySignals.filter(s=>s.signalType==="stack_trace_leak").map(s=>s.sampleSnippet)];
  const indicator=texts.map(text=>text && stackEvidence(text)).find(Boolean);
  return {confidence:"suspected",reason:"HTTP "+event.statusCode+" · "+(indicator ?
    "响应命中"+indicator+"，请核对返回内容及可见范围。" :
    "仅有异常特征，现有证据不足以确认完整堆栈或调试页泄露。请核对响应正文。")};
}

export function responsePageReview(code:string, event:IngestEvent) {
  const page = event.maskedResponseSnippet?.trim();
  if (event.findings.some(f => f.direction === "response_body" && (f.level === "L3" || f.level === "L4"))) return;
  if (code==="STACK_TRACE_LEAK" && !event.ephemeralRaw?.truncated &&
    shortSpringPage(event.statusCode,event.responseBytes,event.securitySignals,page,event.ephemeralRaw?.responseBody,event.ephemeralRaw?.responseSnippet)) {
    return {title:"HTTP "+event.statusCode+" 默认错误页，未见堆栈证据",reason:springPageReason};
  }
  if (!page) return;
  if (code === "SQLI_ATTACK_DETECTED" && event.statusCode === 301 &&
    !event.securitySignals?.some(s => s.signalType !== "sqli_payload") &&
    /^<html>\s*<head><title>301 Moved Permanently<\/title><\/head>\s*<body>\s*<center><h1>301 Moved Permanently<\/h1><\/center>\s*<hr><center>nginx(?:\/[\d.]+)?(?: \((?:Ubuntu|Debian)\))?<\/center>\s*<\/body>\s*<\/html>$/i.test(page)) {
    return {title:"SQL 注入尝试，响应为 301 跳转",reason:"请求命中注入特征，响应为 Nginx 标准跳转页。已保留攻击记录，未见数据库执行证据。"};
  }
  if (code === "SENSITIVE_DEBUG_PATH_EXPOSED" && event.method === "GET" && event.statusCode === 200 &&
    /\/\.env$/i.test(event.rawPath) && /^<!doctype html>\s*<html\b[^>]*>\s*<head\b/i.test(page) &&
    /<link\b[^>]*\bhref=["']\/_next\//i.test(page) && /<script\b[^>]*\bsrc=["']\/_next\//i.test(page) &&
    !/^\s*(?:export\s+)?[a-z_]\w*\s*=/im.test(page)) {
    return {title:"敏感路径返回前端页面",reason:"响应摘要匹配 Next.js 页面，未见配置赋值。仅据路径与 HTTP 200 无法确认文件泄露。"};
  }
}

export function reviewHit(code: string, fields: IngestFinding[]): RiskReview | undefined {
  if (code === SHADOW_FLOW) {
    if (fields.every(f=>ambiguousNumber(f.jsonPath,f.dataType))) return {
      confidence:"watch",reason:"仅在非结构化内容、链接或编号中匹配到数字，尚不能确认数据类型。"};
    return {confidence:"watch",reason:"接口尚未纳管，响应出现敏感字段。请在资产管理核对归属和访问权限。"};
  }
  if (code==="SIGNED_URL_LIFETIME") return {confidence:"high",reason:"资源签名有效期超过 24 小时。旧版 OSS 按剩余时长计算，V4 按声明时长计算，直传表单按签发时间和策略到期时间计算。未校验签名有效性。"};
  if (code==="SIGNED_URL_SCOPE") return {confidence:"suspected",reason:"签名链接出现桶级、列表或管理操作特征，或签名范围异常。请核对授权。"};
  if (code==="CLOUD_ACCESS_SECRET") return {confidence:"suspected",reason:"识别到云密钥 Secret 字段特征，未验证是否在用。"};
  if (code===QUERY_RULE) return queryAssessment(fields.map(f=>f.dataType)).review;
  if (code==="SECRET_KEY_RESPONSE_LEAK" && fields.some(f=>f.dataType==="private_key")) return {...privateKeyReview};
  if (code === "SECRET_KEY_RESPONSE_LEAK") return {
    confidence:fields.some(f=>!["password","secret_key"].includes(f.dataType)) ? "high" : "suspected",
    reason:"响应命中凭证特征。仅按字段名识别的值需要进一步核实。"};
  if (code === "BULK_SENSITIVE_EXPORT") return {confidence:"high",reason:"单次响应有至少 20 个可区分的高敏值，已排除重复计数。"};
  if (code === "UNAUTH_SENSITIVE_PLAINTEXT") return {
    confidence:"suspected",reason:"响应含高敏数据，未观测到常规凭据。请核实网关和业务鉴权。"};
  if (code === "EXCESSIVE_PII_EXPOSURE") return {confidence:"suspected",reason:"同一响应包含多类个人信息，请核对业务必要性。"};
}

type Evidence = {matchedPaths:string[]; matchedDataTypes:string[]; matchedCount:number};
export function classifyHistorical(code: string, evidence: Evidence[]): RiskReview | null {
  if (!evidence.length) return null;
  if (["SECRET_KEY_RESPONSE_LEAK", SHADOW_FLOW, AUTH_REVIEW, "BULK_SENSITIVE_EXPORT"].includes(code)
    && evidence.every(e=>e.matchedDataTypes.length>0 && e.matchedDataTypes.every(accessId))) return {...idOnlyReview};
  if (code === SHADOW_FLOW) return {confidence:"watch",reason:"未纳管状态仅用于资产治理，原始命中保留供复核。"};
  if (!RESPONSE_RULES.includes(code)) return null;
  if (evidence.every(e=>e.matchedDataTypes.length===1 && e.matchedDataTypes[0]==="password" &&
    e.matchedPaths.length>0 && e.matchedPaths.every(passwordMetadata))) {
    return {confidence:"watch",reason:"历史证据只命中密码开关、策略或状态字段，缺少实际凭证泄露证据。"};
  }
  return null;
}

export function evidenceReview(value: unknown): RiskReview | undefined {
  if (!value || typeof value !== "object" || !("riskReview" in value)) return;
  const r = value.riskReview;
  if (!r || typeof r !== "object" || !("confidence" in r) || !("reason" in r) ||
    typeof r.reason !== "string") return;
  if (r.confidence !== "high" && r.confidence !== "suspected" && r.confidence !== "watch") return;
  const relatedRules = "relatedRules" in r && Array.isArray(r.relatedRules)
    ? r.relatedRules.filter((v): v is string => typeof v === "string" && RESPONSE_RULES.includes(v)) : undefined;
  const key = KeyEvidenceSchema.safeParse("keyEvidence" in r ? r.keyEvidence : undefined);
  return {confidence:r.confidence, reason:r.reason, relatedRules, ...(key.success && {keyEvidence:key.data})};
}

export const LOGIN_REVIEW_TITLE="登录会话令牌签发待观察";
export function factReview(fact:{status:string;title?:string;severity?:string;rule:{code:string};endpoint?:{normalizedPath:string}}, latest?:{
  occurredAt?:Date|string; httpStatus?:number; maskedRequestJson:unknown; matchedDataTypes:string[];matchedPaths:string[]; matchedCount:number;
}): RiskReview {
  if (fact.rule.code === "SENSITIVE_DEBUG_PATH_EXPOSED" && fact.endpoint && apiDocsPath(fact.endpoint.normalizedPath)==="asset") {
    return {confidence:"watch",reason:"历史规则命中了 Swagger UI 静态资源。仅凭路径和 HTTP 200 无法证明配置泄露，请复核原处置和独立的敏感内容证据。"};
  }
  if (fact.rule.code === "API_DOCS_REVIEW" && fact.status !== "confirmed") {
    return {confidence:"suspected",reason:"文档路径返回成功，尚未证实未授权访问。请核对文档是否应公开、访问权限和实际返回的接口定义。"};
  }
  if (fact.status === "confirmed") return {confidence:"high",reason:"风险已由管理员确认。"};
  if (fact.rule.code === "CLEARTEXT_PASSWORD_TRANSPORT" && latest?.matchedDataTypes.includes("password")) {
    const summary = latest.maskedRequestJson;
    const hop = summary && typeof summary === "object" && "plaintextHttp" in summary ? summary.plaintextHttp : null;
    if (hop && typeof hop === "object" && "scope" in hop && hop.scope === "non_loopback") {
      return {confidence:"suspected",reason:"采集点在非回环 HTTP 链路上识别到密码字段。请分别核对公网入口是否使用 HTTPS、代理到后端是否加密，以及字段值是否为原始密码。"};
    }
  }
  if (latest && fact.rule.code===QUERY_RULE) {
    const grade=queryAssessment(latest.matchedDataTypes);
    if (fact.severity==="medium" && grade.severity==="low") return {
      confidence:"suspected",reason:"当前级别保留此前较高的定级。最新证据仅命中低危参数，请核对历史证据与规则配置。",
    };
    return grade.review;
  }
  const review = evidenceReview(latest?.maskedRequestJson);
  if (fact.rule.code==="STACK_TRACE_LEAK") {
    if (fact.status==="observing" && fact.title?.includes("默认错误页")) return {confidence:"watch",reason:springPageReason};
    if (review?.confidence==="watch" && fact.status!=="observing")
      return {confidence:"suspected",reason:"最新一次仅命中默认错误页，较早的异常证据仍需复核。"};
    if (!review) return {confidence:"suspected",reason:"历史记录仅有异常特征，需核对响应中是否包含调用栈、源码行号或调试详情。"};
  }
  if (REQUEST_RULES.includes(fact.rule.code)) {
    if (fact.rule.code===WEAK_RULE && fact.status!=="observing" && review?.confidence!=="suspected")
      return {confidence:"suspected",reason:"请核对历史认证审计与业务响应。单次密码提交或 HTTP 200 无法证明登录成功。"};
    if (review) return review;
    if (fact.rule.code===WEAK_RULE && fact.title?.startsWith(rejectedPassword.title+" (")) return rejectedPassword.review;
    return requestAssessment(fact.rule.code,latest?.httpStatus ?? 0).review;
  }
  if (fact.status==="observing" && fact.rule.code==="SECRET_KEY_RESPONSE_LEAK" &&
      fact.title?.startsWith(LOGIN_REVIEW_TITLE+" (") && latest?.matchedDataTypes.length===1 && latest.matchedDataTypes[0]==="jwt")
    return {confidence:"watch",reason:"历史命中符合单组会话令牌签发特征。接口字段清单不能证明每次授权都有效。",relatedRules:review?.relatedRules};
  if (fact.status==="observing" && latest?.matchedDataTypes.length && latest.matchedDataTypes.every(accessId))
    return review?.confidence==="watch" ? review : {...idOnlyReview};
  if (fact.rule.code===HEADER_RULE) return headerReview(latest?.maskedRequestJson,latest?.occurredAt);
  if (fact.rule.code==="SECRET_KEY_RESPONSE_LEAK" && review?.keyEvidence) {
    if (review.confidence==="watch" && fact.status!=="observing") return {
      confidence:"suspected",reason:"最新证据仅供观察，先前的待处理证据仍需复核。",relatedRules:review.relatedRules};
    return review;
  }
  if (latest && fact.status!=="observing") {
    if (fact.rule.code==="SECRET_KEY_RESPONSE_LEAK" && latest.matchedDataTypes.includes("private_key") &&
      frontendAsset.test(fact.endpoint?.normalizedPath ?? "") && latest.matchedPaths.includes("$raw"))
      return {confidence:"suspected",reason:"旧版在前端静态资源中匹配到私钥特征，未记录结构校验结果。请核对构建产物，或查看升级后的新证据。",relatedRules:review?.relatedRules};
    if (fact.rule.code==="SECRET_KEY_RESPONSE_LEAK" && latest.matchedDataTypes.includes("private_key"))
      return {...privateKeyReview,relatedRules:review?.relatedRules};
  }
  if (fact.status==="observing" && (fact.rule.code===AUTH_REVIEW || fact.rule.code===PII_REVIEW) && review?.confidence!=="watch") return passiveReview(fact.rule.code,"");
  if (review && (review.confidence !== "watch" || fact.status==="observing")) return review;
  if (fact.status==="observing") {
    if (latest && fact.rule.code===SHADOW_FLOW && latest.matchedPaths.some(p=>p.startsWith("$.query."))) {
      return {confidence:"watch",reason:"URL 参数风险单独评估，影子接口仅保留资产治理记录。"};
    }
    return classifyHistorical(fact.rule.code,latest?[latest]:[]) ??
      {confidence:"watch",reason:"保留命中证据供复核，暂不计入待处置风险。"};
  }
  return {confidence:"suspected",reason:"规则已命中，请结合访问权限、用途和响应证据核实影响。"};
}

// Only de-duplicate passive governance hints. A credential fingerprint cannot establish ownership.
export function singleProfileRead(event:IngestEvent, fields:IngestFinding[]) {
  if (event.method!=="GET" || event.statusCode!==200 || event.authType!=="bearer" ||
    !/^act_[a-f0-9]{20}$/.test(event.actorHash) || !event.maskedRequest.headerKeys.some(k=>k.toLowerCase()==="authorization") ||
    event.rawPath!==event.normalizedPath || !/\/(?:mine\/info|me(?:\/profile)?|profile\/me|users?\/me)\/?$/i.test(event.rawPath) ||
    event.responseValuesIncomplete || event.ephemeralRaw?.truncated || event.requestKeys.length || event.maskedRequest.queryKeys.length ||
    event.maskedRequest.maskedQuery || event.securitySignals.length || event.responseKeys.length>=500 ||
    event.responseKeys.some(k=>k.includes("[")) || (event.responseDistinctPhoneCount??0)>1 ||
    !fields.length || fields.length>3 || new Set(fields.map(f=>f.dataType)).size!==fields.length) return false;
  const parent=fields[0].jsonPath.slice(0,fields[0].jsonPath.lastIndexOf("."));
  if(!/^\$(?:\.data)?(?:\.(?:user|profile))?$/i.test(parent))return false;
  return fields.every(f=>f.direction==="response_body" && f.matchedCount===1 && event.responseKeys.includes(f.jsonPath) &&
    f.jsonPath.slice(0,f.jsonPath.lastIndexOf("."))===parent &&
    ((f.dataType==="cn_phone" && /^(?:mobile|phone|phonenumber|mobilephone)$/.test(leaf(f.jsonPath))) ||
     (f.dataType==="china_id_card" && /^(?:idnumber|idcard|idcardno|identityno)$/.test(leaf(f.jsonPath))) ||
     (f.dataType==="email" && leaf(f.jsonPath)==="email")));
}

type CredentialField=Pick<IngestFinding,"jsonPath"|"dataType"|"matchedCount">;

export function codeBindingPath(path:string) {
  // Only binding actions qualify. A token in a lookup, export or unbind response still needs review.
  const parts=path.replace(/\/$/,"").toLowerCase().split("/");
  const action=parts.pop()?.replace(/[-_]/g,"");
  return !!action && !parts.some(p=>/^(?:export|bulk|batch|list|unbind)$/.test(p)) &&
    (/^(?:verifyandbind|bindphone|bindmobile|bindwx|bindwechat|phonebind|mobilebind|wxbind|wechatbind)$/.test(action) ||
     (/^(?:bind|binding)$/.test(parts.at(-1)??"") && /^(?:confirm|verify|bind|verifycode|verifyphone)$/.test(action)));
}

export function bindingIssuance(event:Pick<IngestEvent,"rawPath"|"normalizedPath"|"method"|"statusCode"|"responseValuesIncomplete"|
  "ephemeralRaw"|"securitySignals"|"requestKeys"|"responseKeys">, fields:CredentialField[]) {
  const {rawPath,normalizedPath,requestKeys:request,responseKeys:response}=event;
  if (event.method!=="POST" || event.statusCode!==200 || rawPath!==normalizedPath ||
    event.responseValuesIncomplete || event.ephemeralRaw?.truncated || event.securitySignals.length ||
    response.length>=500 || response.some(k=>k.includes("["))) return false;
  if(codeBindingPath(rawPath)){
    const wechat=request.some(k=>/^\$\.wx_?login_?code$/i.test(k));
    const mobile=request.some(k=>/^\$\.(?:phone|mobile|phone_?number)$/i.test(k));
    const sms=request.some(k=>/^\$\.(?:sms_?code|otp|verification_?code|verify_?code)$/i.test(k));
    const phoneGrant=wechat && request.some(k=>/^\$\.phone_?code$/i.test(k));
    if(!phoneGrant && !(mobile && (sms || (wechat && request.includes("$.code")))))return false;
    if(request.length>=500 || request.some(k=>k.includes("[")) || !response.includes("$.data.user.id") ||
       response.some(k=>/^(?:password|passwd|pwd|privatekey|clientsecret|accesskeysecret|secretkey)$/.test(leaf(k))))return false;
    const tokens=response.filter(k=>/token$/i.test(k));
    return tokens.length===1 && tokens[0]==="$.data.token" && fields.length===1 && fields[0].dataType==="jwt" &&
      fields[0].jsonPath===tokens[0] && fields[0].matchedCount===1;
  }
  if(!request.includes("$.wxLoginCode"))return false;
  const pair=/\/binding\/query-user\/?$/.test(rawPath) && request.includes("$.phoneCode") &&
    response.includes("$.data.session.expiresIn") && response.includes("$.data.session.user.id");
  const single=/\/binding\/verify-password-and-bind\/?$/.test(rawPath) &&
    request.includes("$.account") && request.includes("$.password") && response.includes("$.data.user.id");
  if (!pair && !single) return false;
  const expected=pair?["$.data.session.accessToken","$.data.session.refreshToken"]:["$.data.token"];
  return fields.length===expected.length && expected.every(k=>response.includes(k) &&
    fields.some(f=>f.jsonPath===k && f.dataType==="jwt" && f.matchedCount===1)) &&
    !response.some(k=>/token$/i.test(k) && !expected.includes(k));
}

export function codeLoginPath(path:string) {
  return /\/(?:(?:silent|passwordless|wx|wechat|weixin)[-_]?login|(?:wx|wechat|weixin)\/login|login\/(?:silent|passwordless|wx|wechat|weixin)|(?:auth|oauth2?)\/(?:silent|passwordless|wx|wechat|weixin))\/?$/i.test(path);
}

function loginInputMatches(mode:string, keys:string[]) {
  if(keys.length>=500 || keys.some(k=>k.includes("[")))return false;
  const phone=keys.some(k=>/^\$\.(?:phone|mobile|phone_?number)$/i.test(k));
  if(mode==="password"){
    const account=phone || keys.some(k=>/^\$\.(?:user_?name|account|email|login_?name)$/i.test(k));
    return account && keys.some(k=>/^\$\.(?:password|passwd|pwd)$/i.test(k));
  }
  return phone && keys.some(k=>/^\$\.(?:code|sms_?code|otp|verification_?code|verify_?code)$/i.test(k));
}

export function observedCredentialContext(event:Pick<IngestEvent,"rawPath"|"method"|"statusCode"|"responseKeys"|"maskedResponseSnippet"|"requestKeys"|"responseValuesIncomplete"|"securitySignals"|"ephemeralRaw">,
  path:string,fields:CredentialField[],findings:IngestFinding[]):RiskReview|null {
  if (!fields.length || event.responseValuesIncomplete) return null;
  if(codeBindingPath(path) && fields.some(f=>f.dataType==="jwt")){
    return bindingIssuance({...event,normalizedPath:path},fields)
      ? {confidence:"watch",reason:"绑定请求含验证码或微信授权字段，响应仅命中一个用户会话 JWT。仍需独立核对授权。"}
      : null;
  }
  const exchange = /\/(?:session\/(?:create|renew|refresh)|oauth2\/token|auth\/(?:exchange|refresh-session))\/?$/i.test(path);
  const mode = /\/login\/(sms|phone|mobile|password)\/?$/i.exec(path)?.[1].toLowerCase();
  const login = !!mode || codeLoginPath(path);
  if(mode && (event.rawPath!==path || /(?:bulk|batch|dump|debug|config)/i.test(path)))return null;
  // A provider name alone is not evidence of successful code exchange.
  if(login || exchange || /\/(?:auth|oauth2?|oidc)\/(?:(?:wechat|weixin|wx|google|github|apple|sso|oidc)(?:\/callback)?|callback)\/?$/i.test(path)){
    if(login && (event.ephemeralRaw?.truncated || event.securitySignals.length ||
      event.responseKeys.some(k=>/^(password|passwd|pwd|privatekey|clientsecret|accesskeysecret|secretkey)$/.test(leaf(k)))))return null;
    const hasInput=mode ? loginInputMatches(mode,event.requestKeys) :
      event.requestKeys.some(k=>/^\$\.(?:code|authorization_?code|id_?token)$/i.test(k) ||
        (login && /^\$\.(?:wx_?(?:login_?)?code|js_?code|login_?code|otp|sms_?code|verification_?code)$/i.test(k)) ||
        (exchange && /^\$\.refresh_?token$/i.test(k)));
    if(!hasInput || event.method!=="POST" || ![200,201].includes(event.statusCode) ||
      /(?:unbind|export|list)/i.test(path) ||
      fields.some(f=>f.dataType!=="jwt" || f.matchedCount!==1) || fields.length>2)return null;
    const access=fields.find(f=>/^\$(?:\.data)?\.access_?token$/i.test(f.jsonPath) ||
      (login && /^\$(?:\.data)?\.session\.access_?token$/i.test(f.jsonPath)));
    if(!access)return null;
    const prefix=access.jsonPath.slice(0,access.jsonPath.lastIndexOf(".")+1);
    const keys=event.responseKeys;
    const names=keys.filter(k=>k.startsWith(prefix) && !k.slice(prefix.length).includes(".")).map(leaf);
    if(keys.length>=500 || !fields.every(f=>keys.includes(f.jsonPath)) ||
      (fields.length===2 && !fields.some(f=>f.jsonPath.startsWith(prefix) && leaf(f.jsonPath)==="refreshtoken")) ||
      keys.some(k=>k.includes("[") || (/token$/i.test(k) && (!k.startsWith(prefix) ||
        !/^(?:access|refresh)_?token$/i.test(k.slice(prefix.length))))) ||
      names.filter(n=>n==="accesstoken").length!==1 || names.filter(n=>n==="refreshtoken").length>1 ||
      !names.includes("expiresin") || !(names.includes("refreshtoken") || names.includes("tokentype")))return null;
    return {confidence:"watch",reason:"授权交换响应中仅见单组会话令牌，含同层有效期信息。"};
  }
  return credentialContext(event.method,path,event.statusCode,[...new Set(fields.map(f=>f.dataType))],
    fields.map(f=>f.jsonPath),event.maskedResponseSnippet,
    findings.some(f=>f.direction==="request_body" && f.dataType==="password"),
    event.responseKeys,fields.reduce((sum,f)=>sum+f.matchedCount,0));
}

export function authTokenIssuancePath(path: string): boolean {
  const clean = path.trim().split("?")[0]?.split("#")[0] ?? "";
  if (!clean || /(?:unbind|export|list|bulk|batch|dump|debug|config)/i.test(clean)) return false;
  return (
    /(?:^|\/)(?:auth|login|signin|sign-in|signup|sign-up|register|token|oauth|session|refresh|authenticate)(?:\.do)?$/i.test(clean) ||
    /(?:^|\/)(?:(?:register|sign[-_]?up|login|sign[-_]?in)(?:[-_](?:by[-_])?(?:phone|mobile|sms|email|code|password|account|wx|wechat|weixin|app|miniapp))|(?:phone|mobile|sms|email|account)[-_](?:register|sign[-_]?up|login|sign[-_]?in)|(?:refresh|renew)[-_](?:access[-_]?)?token|token[-_](?:refresh|renew))(?:\.do)?$/i.test(clean)
  );
}

// Token issuance and signed downloads need context. Keep them reviewable;
// a second credential or an unrelated field must still alert independently.
export function credentialContext(method:string,path:string,status:number,types:string[],paths:string[],
  snippet:string|null|undefined,hasPasswordInput:boolean,responseKeys:readonly string[]=[],matchedCount=paths.length): RiskReview | null {
  if (status < 200 || status >= 300 || !paths.length || types.length!==1) return null;
  // Code logins require the request and response metadata checked above.
  if (types[0]==="jwt" && (codeLoginPath(path) || codeBindingPath(path))) return null;
  if (types[0]==="jwt") {
    // A repeated token field or a collection is not a single session response.
    if (matchedCount!==paths.length || paths.length>2) return null;
    if (paths.length===2 && (!paths.some(p=>/\.(?:access_?)?token$/i.test(p)) ||
      !paths.some(p=>/\.refresh_?token$/i.test(p)) ||
      paths[0].slice(0,paths[0].lastIndexOf("."))!==paths[1].slice(0,paths[1].lastIndexOf(".")))) return null;
    if (/\/(?:auth|oauth)\/(?:demo|access)[-_]token\/?$/i.test(path)) {
      const access=/^(\$(?:\.data)?)\.access_?token$/i.exec(paths[0]);
      if (method!=="POST" || status!==200 || paths.length!==1 || !access || !responseKeys.includes(paths[0]) ||
        /(?:unbind|export|list)/i.test(path)) return null;
      const prefix=access[1]+".";
      if (!responseKeys.some(k=>k===prefix+"tokenType" || k===prefix+"token_type") ||
          !responseKeys.some(k=>k===prefix+"expiresIn" || k===prefix+"expires_in")) return null;
      return {confidence:"watch",reason:"令牌签发响应仅命中单个访问令牌，包含同层令牌类型和有效期。权限范围仍需单独核对。"};
    }
  }
  const authEndpoint = authTokenIssuancePath(path);
  const pairedSession = paths.some(p=>/\.session\.(?:access_?)?token$/i.test(p)) &&
    paths.some(p=>/\.session\.refresh_?token$/i.test(p));
  const issuancePath = /(?:^|\/)[^/]*(?:bind|verify|sign[-_]?in|login|oauth|session)[^/]*$/i.test(path) ||
    (pairedSession && /\/(?:bind|binding|userBind|accountBind)\/[^/]+$/i.test(path));
  if (types[0]==="jwt" && method==="POST" && (issuancePath || authEndpoint) && !/(?:unbind|export|list)/i.test(path) &&
    paths.every(p=>/^\$(?:\.data)?(?:\.session)?\.(?:access_?token|refresh_?token|token)$/i.test(p)) &&
    !responseKeys.some(k=>k.includes("[") && /token$/i.test(k)) &&
    (authEndpoint || hasPasswordInput || pairedSession)) {
    return {confidence:"watch",reason:"成功的身份验证、注册或令牌刷新请求返回会话令牌，仍需核对签发条件。"};
  }
  if ((types[0]==="aliyun_ak" || types[0]==="aws_ak") && snippet && !/accesskeysecret|secretkey|privatekey/i.test(snippet) &&
    paths.every(p=>/(?:photo|image|url|href|avatar|icon)$/i.test(p))) {
    let data: unknown;
    try { data = JSON.parse(snippet); } catch { return null; }
    const signed = (value: unknown) => {
      if (typeof value!=="string" || !/^https?:\/\//i.test(value)) return false;
      let url: URL;
      try { url = new URL(value); } catch { return false; }
      const params = url.searchParams;
      if (url.username || url.password) return false;
      if (types[0]==="aws_ak") return /^(?:[\w.-]+\.)?s3(?:[.-][\w-]+)?\.amazonaws\.com$/.test(url.hostname) &&
        !!params.get("X-Amz-Credential") && !!params.get("X-Amz-Signature");
      return url.hostname.endsWith(".aliyuncs.com") && !!(params.get("OSSAccessKeyId") || params.get("x-oss-credential")) &&
        !!(params.get("Signature") || params.get("x-oss-signature"));
    };
    if (paths.every(path => {
      if (!path.startsWith("$.")) return false;
      let nodes: unknown[] = [data];
      for (const part of path.slice(2).split(".")) {
        const name = part.replace(/\[\*\]$/, "");
        nodes = nodes.flatMap(node => {
          if (!node || typeof node!=="object" || !Object.hasOwn(node,name)) return [];
          const next: unknown = Reflect.get(node,name);
          return part.endsWith("[*]") ? Array.isArray(next) ? next : [] : [next];
        });
      }
      return nodes.length > 0 && nodes.every(signed);
    })) return {confidence:"watch",reason:"签名资源链接中出现访问密钥 ID，需核对有效期与授权范围，尚无密钥本体泄露证据。"};
  }
  return null;
}

export const AUTH_REVIEW = "UNAUTH_SENSITIVE_PLAINTEXT";
export const PII_REVIEW = "EXCESSIVE_PII_EXPOSURE";
export const AUTH_GUIDANCE = "先核对网关、请求签名和业务会话是否限制访问，再核实返回字段是否必要。确认越权后收紧权限并裁剪响应。";

export function businessIdentifier(path:string) {
  return /^(?:(?:active|parent|owner)?(?:dept|department|org|organization|tenant|menu|role|region|district|area|company|project|workflow|process|task|form|order|trace|request|transaction|record|serial|batch)(?:ids?|no|number)|timestamp)$/.test(leaf(path.replace(/(?:\[\*\])+$/,"")));
}

// Field names alone are untrusted. They explain uncertainty, never grant
// access or suppress independent leak, bulk, URL or attack rules.
export function authClue(headers:string[],body:string[],query:string[],shape?:string) {
  const keys=(names:string[])=>names.map(leaf);
  const gateway=/^(?:x)?(?:authenticateduser|authrequestuser|forwardeduser|remoteuser|gatewayuser|gatewaytoken|consumerid|sslclientverify|verifieduser|authrequestemail)$/;
  const sign=/^(?:x)?(?:request|api|app|management|gateway|auth)?sign(?:ature)?$/;
  const token=/^(?:x)?(?:(?:access|refresh|session|auth|user|login|sso|api|app|csrf)?token|sessionid|jsessionid|ticket|apikey|jwt|authorization|authcode|password|passwd|pwd)$/;
  if(keys(headers).some(k=>gateway.test(k))) return "网关身份头";
  if(keys([...headers,...body,...query]).some(k=>sign.test(k))) return "请求签名字段";
  if(keys(headers).some(k=>token.test(k))) return "认证请求头";
  if(keys(body).some(k=>token.test(k)) || (shape && /"(?:token|access_token|refresh_token|password|pwd|api_key|authorization)"\s*:/i.test(shape))) return "请求体凭据字段";
  if(keys(query).some(k=>token.test(k))) return "查询参数凭据字段";
}

export function passiveReview(code:string,path:string,clue?:string): RiskReview {
  if (/\.(?:ico|png|jpe?g|gif|webp|woff2?|css)$/i.test(path)) {
    return {confidence:"watch",reason:"静态资源路径与敏感响应特征不一致，请先核对请求响应配对、重写及回退路由。"};
  }
  if(code===PII_REVIEW) return {confidence:"watch",reason:"同一响应出现多类个人信息，需结合调用者权限和业务用途判断是否超范围返回。"};
  return {confidence:"watch",reason:(clue ? "发现"+clue+"，有效性未知。" : "采集点未识别常规凭据，网关及业务鉴权状态未知。")+"仅凭响应字段不能确认匿名访问或越权。"};
}

export function historicalNumberLabel(type:string, paths:string[]) {
  if ((type==="cn_phone" || type==="bank_card") && paths.some(businessIdentifier)) {
    if(paths.every(businessIdentifier)) return "业务编号（历史匹配）";
    if(type==="bank_card" && !paths.some(p=>/card|bank|account|pan|银行卡/i.test(leaf(p)))) return "疑似卡号或业务编号";
  }
}

export function evidenceAuthHint(metadata:unknown) {
  if (!metadata || typeof metadata!=="object" || !("authClue" in metadata)) return;
  const hint=metadata.authClue;
  if (typeof hint==="string" && ["网关身份头","请求签名字段","认证请求头","请求体凭据字段","查询参数凭据字段"].includes(hint)) return hint+"待核实";
}
