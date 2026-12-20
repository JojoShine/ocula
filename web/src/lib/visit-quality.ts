import { internalHost } from "./internal-networks";
import { visitSource } from "./attack-trace";
import type { IngestEvent } from "./protocol";

// The whole final segment must be a probe route, not a business path containing "health".
export const prefixedHealth=/^\/(?:[^/?#]+\/)+(?:healthz?|readyz|livez)\/?$/i;
export const pathReason="业务前缀后的健康检查路径";

// Labels describe observed signals only. They never exempt traffic from security rules.
export function visitQuality(event:IngestEvent,agentId:string,logOnly:boolean) {
  const {sourceIp,sourceBasis,peerIp}=visitSource(event,agentId);
  const path=event.normalizedPath||event.rawPath;
  const ua=event.attackTrace?.userAgent??"";
  const family=event.quality?.family;
  const keys=new Set(event.maskedRequest.headerKeys.map(k=>k.toLowerCase()));
  const browser=keys.has("sec-fetch-site") && keys.has("sec-fetch-mode");
  const uaSeen=family?family!=="absent":!!ua||keys.has("user-agent");
  const identitySeen=event.authType!=="none" && /^act_[a-f0-9]{20}$/.test(event.actorHash??"");
  const client=event.quality?.client??family??(browser||/^Mozilla\//i.test(ua)?"browser":"other");
  const service=client==="service" || /^(?:grpc|Java|Go-http-client|okhttp|Apache-HttpClient)\//i.test(ua);
  const trustedLocal=sourceBasis!=="reported" && !!sourceIp && internalHost(sourceIp);
  const internalPath=/^\/(?:internal|rpc|service-to-service|intranet|feign)\//i.test(path);
  const partnerPath=/\/(?:open-?api|partner|webhook|callback|third-party)(?:\/|$)/i.test(path);
  const apiClient=event.authType==="api_key" || keys.has("x-app-id") || keys.has("x-api-key");
  const clientType=client==="browser" && /\/(?:miniprogram|mini-program|wxapp)\//i.test(path)?"mini"
    :client==="service" && /\/(?:mobile|app|android|ios)\//i.test(path)?"app":client;
  const result=(predicted:string,classReason:string,classConfidence="medium")=>({
    ip:sourceIp,peerIp,sourceBasis,trafficClass:predicted,predicted,classReason,classConfidence,clientType,
    uaSeen:logOnly&&!family?null:uaSeen,identitySeen:logOnly?null:identitySeen});
  if(client==="scanner")return result("scanner","客户端声明为扫描工具","high");
  if(client==="bot")return result("bot","爬虫或无头浏览器标记");
  if(family==="probe" || /^\/(?:healthz?|readyz?|livez?|actuator\/health|ping|status\/health)\/?$/i.test(path) && /^(?:GET|HEAD)$/.test(event.method) ||
    /^(?:kube-probe|ELB-HealthChecker|GoogleHC|Prometheus)\//i.test(ua))return result("health","探针客户端或健康检查路径","high");
  if(family==="scheduled" || /^(?:cron|quartz|xxl-job|kube-cronjob|airflow)(?:\/|\s|$)/i.test(ua))return result("scheduled","调度器客户端","high");
  if(partnerPath && (apiClient || service || client==="script"))return result("partner","开放接口或回调路径，具备调用方特征");
  if(internalPath && (service||trustedLocal))return result("internal","内部路径与服务客户端或内网来源同时出现");
  if(["mini","wechat","app","browser"].includes(clientType)||browser)return result("user",clientType!==client?"客户端与应用路径组合推断":"浏览器或移动端标记",clientType!==client?"low":"medium");
  if(service && trustedLocal && sourceBasis==="proxy")return result("internal","可信代理还原内网来源，使用服务客户端");
  if(client==="script" || service)return result("automation","脚本或服务客户端，归属待核实","low");
  if(/^(GET|HEAD)$/i.test(event.method)&&event.authType==="none"&&!uaSeen&&prefixedHealth.test(path)
    &&event.statusCode>=200&&event.statusCode<400&&!event.findings.length&&!event.securitySignals?.length&&!event.traversalAudit?.length)
    return result("health",pathReason);
  if(/\/(?:mini-?program|wxapp|wx-mini)\//i.test(path))return {...result("user","小程序业务路径推测，无法确认真实终端","low"),clientType:"mini"};
  if(/\/(?:app|mobile)\//i.test(path))return {...result("user","移动应用路径推测，无法确认真实终端","low"),clientType:"app"};
  return result("unknown",uaSeen?"客户端类型未知，缺少明确的调用用途":"未采集到客户端标识，缺少可匹配的调用特征","low");
}
