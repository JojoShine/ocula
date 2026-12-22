import {feedNames, providers} from "./alert-providers";

type Guide={title:string;signal:string;check:string;action:string;priority?:"low"|"medium"|"high"};
export const UTF8_WATCH="EXT_FEED_CRS_941310_UTF8";
export const utf8Guide:Guide={
  title:"中文编码误匹配观察",priority:"low",
  signal:"命中字段为普通中文，UTF-8 字节组合与 941310 编码特征重合，未见脚本特征。",
  check:"本次仅保留观察，不计入待处置漏洞。同接口的其他命中独立研判。",
  action:"无需放行整个接口或关闭规则。",
};
const probing:Guide={
  title:"疑似网站路径探测",priority:"low",
  signal:"同一来源短时间访问多个不同路径，出现集中失败响应。这是站点级行为，无法据此认定某个接口存在漏洞。",
  check:"核对网关日志中的来源、路径和响应分布，排除授权巡检、爬虫、失效链接及共享出口。目标主机不代表发起方。",
  action:"确认异常后对探测来源限速，并检查后续是否出现非预期成功访问。勿按目标地址封禁。",
};
const xss:Guide={
  title:"疑似跨站脚本（XSS）",priority:"medium",
  signal:"请求命中脚本或标签特征。仅凭命中和 HTTP 200 无法确认浏览器执行了脚本。",
  check:"核对字段用途，排除合法富文本。检查响应编码、输出位置和页面渲染方式。",
  action:"按输出位置编码，对允许的富文本做白名单净化。",
};
const gateway:Guide={
  title:"同一接口反复出现网关错误",priority:"low",
  signal:"内置 Sigma 规则在一批访问中统计到同一接口至少 10 次 502、503 或 504。告警条数与失败请求数分别统计。",
  check:"对照发布、维护窗口与网关重试记录，核对真实受影响请求量。",
  action:"结合上游日志核查连接、超时和服务可用性。",
};
const debug:Guide={
  title:"响应疑似包含调试信息",priority:"medium",
  signal:"响应含错误或调试特征，命中本身不能证明信息泄露。",
  check:"区分普通报错文案和实际的堆栈、内部路径、调试数据。",
  action:"移除对外调试头和异常细节，服务端保留排障日志。",
};
const catalog=new Map<string,Guide>([
  ["crowdsec:crowdsecurity/http-probing",probing],
  ["crowdsec:crowdsecurity/http-generic-bf",{title:"疑似集中认证失败",priority:"medium",
    signal:"同一来源集中触发认证失败，可能在尝试多个凭据。",
    check:"排除过期会话、自动重试及共享出口，核对后续是否登录成功。",action:"核实异常后启用分级限速与多因素认证。"}],
  ["sigma:ffbcb82a-8319-44eb-a1fd-5111a5ac05f2",gateway],
  ["sigma:5411a969-0afd-4abe-9799-11a9f96e3de1",{title:"诊断或隧道方法返回成功",priority:"medium",
    signal:"TRACE 或 CONNECT 请求返回 200、204 或 206。",check:"核对是否为预期代理业务或通用成功页。",
    action:"限制入口允许的 HTTP 方法及代理权限。"}],
  ["crs:941310",{...xss,title:"疑似异常字符编码的跨站脚本（XSS）",
    signal:"请求解码后疑似出现可被 US-ASCII 误读为标签的字节组合。HTTP 200 不能证明脚本执行。",
    check:"核对触发字段和页面字符集，排除中文等多字节文本误匹配，确认内容是否进入可执行的页面上下文。"}],
  ["zap:50001",{title:"自定义被动扫描脚本命中",signal:"同一插件编号可对应不同脚本，单靠编号无法确定风险。",
    check:"在原报告中核对脚本名称、检测条件和实际命中位置。",action:"按脚本对应的安全要求复核，不要对整个插件统一放行。"}],
  ["zap:10023",debug],["zap:10052",{...debug,title:"疑似暴露 ChromeLogger 调试响应头"}],
  ["zap:10024",{title:"URL 疑似携带敏感信息",priority:"medium",signal:"地址参数命中敏感信息特征。",
    check:"区分公开编号与实际敏感值，核对日志及引用来源的可见范围。",action:"移出 URL 中的敏感值并清理日志中的相关记录。"}],
  ["zap:10039",{...debug,title:"响应头疑似暴露后端节点",priority:"low",signal:"响应含 X-Backend-Server。",check:"确认是否只是公开别名。"}],
  ["zap:10096",{title:"响应疑似包含时间戳",priority:"low",signal:"数字格式类似 Unix 时间戳。",
    check:"排除普通数值或预期业务时间。",action:"仅移除不应对外公开的内部时间信息。"}],
]);
const families=new Map<string,Guide>([
  ["941",xss],
  ["942",{title:"疑似 SQL 注入特征",priority:"medium",signal:"输入含类似 SQL 的片段，尚无数据库执行证据。",
    check:"排除搜索表达式及合法语句，核对参数绑定和异常日志。",action:"使用参数化查询，限制动态字段范围。"}],
  ["930",{title:"疑似目录穿越或本地文件包含",priority:"medium",signal:"请求包含异常文件路径特征。",
    check:"排除合法相对路径，检查是否返回了授权范围外的内容。",action:"校验规范化路径并限制可访问目录。"}],
  ["932",{title:"疑似系统命令注入特征",priority:"high",signal:"输入含命令语法特征，尚未证实执行。",
    check:"排除普通符号或技术文本，核对程序调用记录。",action:"避免将输入拼接到命令中，限制进程权限。"}],
]);
const generic:Record<string,string>={crs:"Web 请求或响应规则",sigma:"日志检测规则",zap:"Web 安全检查",crowdsec:"异常访问行为",suricata:"网络流量签名"};
export function guidance(provider:string,rule:string):Guide {
  const exact=catalog.get(provider+":"+rule);
  if(exact)return exact;
  const family=provider==="crs" && /^9\d{5}$/.test(rule) && families.get(rule.slice(0,3));
  if(family)return family;
  return {title:(generic[provider]??"第三方检测")+"命中",signal:"尚无此编号的精确释义，无法仅凭来源等级判断影响。",
    check:provider==="suricata"?"按 SID 核对部署版本的签名、流量方向和会话，排除正常协议行为。":"按原始编号和规则版本核对检测条件，排除授权操作及正常业务。",
    action:"在来源系统复核原始证据，确认受影响对象后再采取措施。"};
}

export function platformLevel(provider:string,rule:string,source:string) {
  const rating=guidance(provider,rule).priority;
  if(rating)return rating;
  return ["critical","high","medium"].includes(source)?source:"low";
}

export function externalName(name:string,code?:string) {
  const provider=providers.find(p=>name.startsWith(feedNames[p]+" · "));
  if(!provider)return;
  const key=name.slice(feedNames[provider].length+3);
  return {provider,key,...(code===UTF8_WATCH?utf8Guide:guidance(provider,key))};
}
