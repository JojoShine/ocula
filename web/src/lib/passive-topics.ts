// Topic labels are for reading suggestions only. They never satisfy a detection condition.
export const topics = {
  disclosure:"敏感数据返回", secret:"凭据与密钥", diagnostic:"错误与调试信息",
  access:"访问控制", injection:"注入类事件", file:"文件访问", behavior:"异常访问",
};
export type Topic = keyof typeof topics;
const rules: Record<Topic,readonly string[]> = {
  disclosure:["BULK_SENSITIVE_EXPORT","EXCESSIVE_PII_EXPOSURE","SHADOW_API_SENSITIVE_FLOW","BEHAVIOR_PAGED","BEHAVIOR_DISTINCT","BEHAVIOR_ANON"],
  secret:["SECRET_KEY_RESPONSE_LEAK","CLEARTEXT_PASSWORD_TRANSPORT","CLEARTEXT_BASIC_AUTH","WEAK_PASSWORD_LOGIN"],
  diagnostic:["API_DOCS_REVIEW","SQL_ERROR_RESPONSE_LEAK","STACK_TRACE_LEAK","SENSITIVE_DEBUG_PATH_EXPOSED"],
  access:["UNAUTH_SENSITIVE_PLAINTEXT","IDOR_TRAVERSAL_BURST"],
  injection:["XSS_ATTACK_DETECTED","XSS_REFLECTED_CONFIRMED","SQLI_ATTACK_DETECTED","CMD_INJECTION_OR_SSRF"],
  file:["PATH_TRAVERSAL_OR_LFI"],
  behavior:["AUTOMATED_REDTEAM_BURST","LOGIN_BRUTE_FORCE_BURST","BEHAVIOR_RATE","BEHAVIOR_SURGE","BEHAVIOR_DORMANT"],
};
export const topicKeys=Object.keys(topics) as Topic[];
export function ruleTopic(code:string) {return topicKeys.find(key=>rules[key].includes(code));}
export function entryTopic(row:{name:string;passive?:{ruleCode:string}}):Topic|undefined {
  if(row.passive) return ruleTopic(row.passive.ruleCode);
  const name=row.name;
  if(/口令|密码|密钥|凭据|password|credential|secret\s*key/i.test(name))return "secret";
  if(/调试|堆栈|错误信息|debug|stack trace/i.test(name))return "diagnostic";
  if(/文件读取|目录遍历|路径穿越|file read|path traversal|directory traversal/i.test(name))return "file";
  if(/注入|跨站脚本|\b(?:xss|ssrf|sqli)\b|injection/i.test(name))return "injection";
  if(/未授权|越权|认证绕过|鉴权绕过|unauthori[sz]ed|authentication bypass/i.test(name))return "access";
  if(/(?:数据|信息)(?:泄露|泄漏)|information disclosure|data leak/i.test(name))return "disclosure";
}
export function declaredService(name:string) {
  const match=/^(.{1,80})@(\d{1,6}(?:\.\d{1,6}){1,3}(?:[-+][a-z0-9.-]{1,16})?)$/i.exec(name.trim());
  return match?{product:match[1].trim(),version:match[2]}:{product:name.trim(),version:null};
}
