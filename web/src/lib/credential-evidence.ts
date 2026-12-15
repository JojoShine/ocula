const CREDENTIAL_WRITE_PATH = /(?:^|\/)(?:login|signin|sign-in|password|token)(?:\/|$)|(?:^|\/)auth\/?$/i;

export const CLEARTEXT_PASSWORD_RULE = {
  code: "CLEARTEXT_PASSWORD_TRANSPORT",
  name: "登录凭据经过明文 HTTP 链路",
  description: "旁路捕获的 HTTP 请求体含密码字段。证据标明采集点所见的明文跳段，公网入口的 TLS 状态需独立核实。",
  category: "authentication",
  severity: "high",
  owaspApiTag: "API2:2023",
  inTheWild: false,
  remediation: "跨机转发使用 HTTPS 并验证上游证书。若网关上的设备也不应接触密码，在独立受信任的应用主机终止 TLS，让网关透传。限制解密后流量的采集权限。",
} as const;

export function isCredentialSubmission(method: string, pathname: string): boolean {
  return /^(?:POST|PUT|PATCH)$/i.test(method) && CREDENTIAL_WRITE_PATH.test(pathname);
}

export function allowsRawEvidence(
  _method?: string,
  _pathname?: string,
  _dataTypes?: readonly string[]
): boolean {
  return true;
}
