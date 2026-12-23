export const providers=["crowdsec","crs","zap","suricata","sigma"] as const;
export type Provider=typeof providers[number];
export const feedNames:Record<Provider,string>={
  crowdsec:"CrowdSec",crs:"OWASP CRS",zap:"ZAP",suricata:"Suricata",sigma:"Sigma / SIEM",
};

export const probeRule="crowdsecurity/http-probing";
export const probeReasons=[
  "未发现升级依据","同源同站 1 小时内至少 3 条或 24 小时内至少 5 条",
  "同一接口失败后出现未识别身份的成功响应，需核对返回内容","同源同站命中异常登录规则",
  "同源同站出现匿名高敏响应，需核实授权","同源同站存在已证实影响的攻击记录",
];

export const gatewayRule="ffbcb82a-8319-44eb-a1fd-5111a5ac05f2";
export function isGateway(row:{provider:string;ruleKey:string}){
  return row.provider==="sigma" && row.ruleKey===gatewayRule;
}
