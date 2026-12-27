import {z} from "zod";
import {deviceInput} from "./ssh-device";
import {feedNames,providers} from "./alert-providers";

export const engines=[...providers,"live"] as const;
export type Engine=typeof engines[number];
export const engineNames={...feedNames,suricata:"Suricata · 离线",live:"Suricata · 实时"};
export const bundles=["runtime","zap","suricata","live"] as const;
export type Bundle=typeof bundles[number];
export const bundle=(k:Engine):Bundle=>k==="sigma"||k==="crowdsec"||k==="crs"?"runtime":k;
export const operations={configure:"应用采集端口",inspect:"检查环境",adopt:"纳管",install:"安装",start:"启动",stop:"停用",upgrade:"升级",
  rules:"更新规则",verify:"验收",logs:"运行日志",remove:"卸载"};
export type Operation=keyof typeof operations;
export const needsPackage=(a:Operation)=>a==="install"||a==="upgrade"||a==="rules";
export const modes={auto:"自动（优先在线下载）",relay:"控制台中转",online:"目标机在线下载",offline:"上传离线包"};
export const hubSchema=z.object({
  web:z.string().regex(/^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,100}$/),
  db:z.string().regex(/^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,100}$/),
  port:z.number().int().min(1).max(65535),
}).strict();
const name=z.string().max(253).regex(/^[a-zA-Z0-9][a-zA-Z0-9.-]*$/);
export const sensorSchema=z.object({
  iface:z.string().regex(/^[a-zA-Z][\w.-]{0,14}$/),
  config:z.object({Server:name,Address:z.string().ip({version:"v4"}),
    Port:hubSchema.shape.port,Host:name,Paths:z.array(z.string().max(256).regex(/^(?:\/[\w-]+)+$/)).min(1).max(64)}).strict(),
}).strict();
const route=z.object({
  Iface:sensorSchema.shape.iface,Address:sensorSchema.shape.config.shape.Address,
  Port:hubSchema.shape.port,Host:name,Dedicated:z.boolean().optional(),
  Paths:z.array(z.string().max(256).regex(/^(?:\/|(?:\/(?!\.{1,2}(?:\/|$))[\w.-]+)+)$/)).min(1).max(64),
}).strict();
export type SensorRoute=z.infer<typeof route>;
export const sensorRoutes=z.array(route).min(1).max(32).superRefine((rows,ctx)=>{
  if(JSON.stringify(rows).length>24000)ctx.addIssue({code:"custom",message:"采集范围过长，请精简路径"});
  rows.forEach((r,i)=>{
    const fail=(message:string)=>ctx.addIssue({code:"custom",path:[i],message});
    if(r.Dedicated?r.Paths.length!==1||r.Paths[0]!=="/":r.Paths.includes("/"))
      fail("仅限已授权的独占端口使用根路径 /");
    for(const other of rows.slice(0,i)){
      if(other.Port!==r.Port||other.Address!==r.Address)continue;
      if(other.Iface!==r.Iface||other.Dedicated||r.Dedicated||other.Host.toLowerCase()===r.Host.toLowerCase()){
        fail("该地址和端口已使用。相同域名请合并路径，独占端口不能共享");
        break;
      }
    }
  });
});
const revision=z.string().regex(/^[a-f0-9]{64}$/);
export function routeError(issue:z.ZodIssue){
  const path=issue.path[0]==="routes"?issue.path.slice(1):issue.path;
  if(!path.length)return issue.code==="custom"?issue.message:"请配置 1 至 32 条采集范围";
  const reason=issue.code==="custom"?issue.message:path[1]==="Paths"&&issue.code!=="too_small"?
    "请填写有效路径前缀，例如 /api、/socket.io，不含查询参数和末尾斜线":sensorError({...issue,path:path.slice(1)});
  return "第 "+(Number(path[0])+1)+" 行 · "+reason;
}
export function sensorError(issue:z.ZodIssue){
  const path=issue.path[0]==="sensor"?issue.path.slice(1):issue.path;
  switch(path[0]==="config"?path[1]:path[0]){
    case "Iface":case "iface":return "请选择采集网卡";
    case "Server":return "请检查控制台 HTTPS 主机配置";
    case "Address":return "请填写采集网卡上实际接收业务流量的 IPv4 地址";
    case "Port":return "业务 TCP 端口须为 1 至 65535 的整数";
    case "Host":return "请填写授权域名，不含协议、端口或路径";
    case "Paths":return issue.code==="too_small"?"请至少填写一个已授权的路径前缀，例如 /orders":
      "最多填写 64 个路径前缀，每个不超过 256 字符，以 / 开头且不以 / 结尾，路径段限字母、数字、下划线和短横线";
    default:return "请检查实时引擎配置";
  }
}
const action=z.enum(["configure","inspect","adopt","install","start","stop","upgrade","rules","verify","logs","remove"]);
export const target=deviceInput.pick({host:true,port:true,username:true,authType:true,fingerprint:true}).strict();
export const engineRequest=target.extend({
  password:z.string().min(1).max(1024).optional(),privateKey:z.string().min(1).max(32768).optional(),
  passphrase:z.string().max(1024).optional(),action,keys:z.array(z.enum(engines)).max(5),
  mode:z.enum(["auto","relay","online","offline"]).default("relay"),hub:hubSchema.optional(),sensor:sensorSchema.optional(),
  routes:sensorRoutes.optional(),revision:revision.optional(),
  confirmed:z.boolean().default(false),proof:z.string().max(120).optional(),
}).strict().superRefine((s,ctx)=>{
  const fail=(message:string)=>ctx.addIssue({code:"custom",message});
  if(s.authType==="password"?!s.password||s.privateKey||s.passphrase:!s.privateKey||s.password)fail("请提供匹配的 SSH 凭据");
  if(s.routes&&(s.keys[0]!=="live"||s.sensor||!["install","configure"].includes(s.action)))fail("请单独配置实时引擎");
  if(s.action==="configure"?!s.routes||!s.revision:!!s.revision)fail("请重新检查采集范围");
  if(s.action==="inspect") {if(s.keys.length)fail("检查环境无需选引擎");return;}
  if(!s.keys.length||new Set(s.keys).size!==s.keys.length||s.keys.includes("live")&&s.keys.length!==1)fail("实时引擎请单独操作");
  if(!s.proof||!s.confirmed)fail("请检查环境并确认操作");
  if(s.action==="install"&&(s.keys[0]==="live"?!s.sensor&&!s.routes:!s.hub))fail("安装配置不完整");
});
export type EngineRequest=z.infer<typeof engineRequest>;
const metric=z.number().int().nonnegative().safe();
const short=z.string().max(128);
export const engineRow=z.object({routes:sensorRoutes.optional(),revision:revision.optional(),key:z.enum(engines),installed:z.boolean(),running:z.boolean(),
  version:short.nullable(),rules:metric.nullable(),at:metric.nullable(),checked:metric.nullable(),
  alerts:metric.nullable(),memory:metric.nullable(),cpu:metric.nullable(),logs:z.array(z.string().max(512)).max(10)});
export const inspection=hubSchema.extend({arch:short,os:short,cores:metric,free:metric,ram:metric,docker:z.boolean(),
  systemd:z.boolean(),ready:z.boolean(),conflicts:z.array(short),ifaces:z.array(short),ipv4:z.record(z.string().ip({version:"v4"})).optional(),errors:z.array(short),
  rows:z.array(engineRow).length(6)}).refine(report=>new Set(report.rows.map(r=>r.key)).size===6);
export type Inspection=z.infer<typeof inspection>;
export type EngineRow=z.infer<typeof engineRow>;
export type CatalogView=Partial<Record<Bundle,{size:number;arch:string;sha256:string;local:boolean;online:boolean;multiPort?:boolean;counts:Partial<Record<Engine,number>>;versions:Partial<Record<Engine,string>>}>>;
export type EngineInventory={
  serverTime:number;
  detector:Awaited<ReturnType<typeof import("./agent-reporting").detectorStatus>>;
  pending:Partial<Record<Engine,number>>;
  paused:number;
  devices:{name:string;host:string;port:number;username:string;fingerprint:string}[];
  nodes:{host:string;port:number;fingerprint:string;checkedAt:string;row:EngineRow;lastPushAt:string|null}[];
  catalog:CatalogView;hitRules:Partial<Record<Engine,number>>;alerts:Partial<Record<Engine,number>>;certificate:boolean;relayHost?:string;
};
export const phases:Record<string,string>={
  embedded:"从本站 Web 镜像读取安装包并校验",busy:"目标机正在变更引擎",
  connect:"正在校验主机指纹并建立 SSH 连接",prepare:"检查管理员权限及 Python 3",inspect:"读取服务、资源和任务状态",
  preflight:"检查系统依赖、冲突和剩余空间",transfer:"传输安装包",digest:"摘要校验通过，正在解包",
  lock:"等待当前检测批次结束",configure:"配置运行环境、规则和上报凭据",verify:"验证检测能力及回传鉴权",
  scopeCheck:"检查端口配置是否已变化及网卡地址是否匹配",
  sensorFeed:"验证实时告警回传地址与凭据",sensorRules:"校验 Suricata 配置与规则",
  sensorStart:"启动实时检测与转发服务",sensorStats:"检查实时服务状态并等待首条采集统计（最长 3 分钟）",
  rollback:"正在回滚本次变更",restored:"已还原原有服务配置",done:"完成",
};
export type EngineEvent={step?:string;message?:string;error?:string;report?:Inspection;proof?:string};
