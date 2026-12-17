import {z} from "zod";
import {deviceInput} from "./ssh-device";
import {feedNames,providers} from "./alert-providers";

export const engines=[...providers,"live"] as const;
export type Engine=typeof engines[number];
export const engineNames={...feedNames,suricata:"Suricata · 离线",live:"Suricata · 实时"};
export const bundles=["runtime","zap","suricata","live"] as const;
export type Bundle=typeof bundles[number];
export const bundle=(k:Engine):Bundle=>k==="sigma"||k==="crowdsec"||k==="crs"?"runtime":k;
export const operations={inspect:"检查环境",adopt:"纳管",install:"安装",start:"启动",stop:"停用",upgrade:"升级",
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
    Port:hubSchema.shape.port,Host:name,Paths:z.array(z.string().min(2).max(256).regex(/^\/[\w/-]+$/)).min(1).max(64)}).strict(),
}).strict();
const action=z.enum(["inspect","adopt","install","start","stop","upgrade","rules","verify","logs","remove"]);
export const target=deviceInput.pick({host:true,port:true,username:true,authType:true,fingerprint:true}).strict();
export const engineRequest=target.extend({
  password:z.string().min(1).max(1024).optional(),privateKey:z.string().min(1).max(32768).optional(),
  passphrase:z.string().max(1024).optional(),action,keys:z.array(z.enum(engines)).max(5),
  mode:z.enum(["auto","relay","online","offline"]).default("relay"),hub:hubSchema.optional(),sensor:sensorSchema.optional(),
  confirmed:z.boolean().default(false),proof:z.string().max(120).optional(),
}).strict().superRefine((s,ctx)=>{
  const fail=(message:string)=>ctx.addIssue({code:"custom",message});
  if(s.authType==="password"?!s.password||s.privateKey||s.passphrase:!s.privateKey||s.password)fail("请提供匹配的 SSH 凭据");
  if(s.action==="inspect") {if(s.keys.length)fail("检查环境无需选引擎");return;}
  if(!s.keys.length||new Set(s.keys).size!==s.keys.length||s.keys.includes("live")&&s.keys.length!==1)fail("实时引擎请单独操作");
  if(!s.proof||!s.confirmed)fail("请检查环境并确认操作");
  if(s.action==="install"&&(s.keys[0]==="live"?!s.sensor:!s.hub))fail("安装配置不完整");
});
export type EngineRequest=z.infer<typeof engineRequest>;
const metric=z.number().int().nonnegative().safe();
const short=z.string().max(128);
export const engineRow=z.object({key:z.enum(engines),installed:z.boolean(),running:z.boolean(),
  version:short.nullable(),rules:metric.nullable(),at:metric.nullable(),checked:metric.nullable(),
  alerts:metric.nullable(),memory:metric.nullable(),cpu:metric.nullable(),logs:z.array(z.string().max(512)).max(10)});
export const inspection=hubSchema.extend({arch:short,os:short,cores:metric,free:metric,ram:metric,docker:z.boolean(),
  systemd:z.boolean(),ready:z.boolean(),conflicts:z.array(short),ifaces:z.array(short),errors:z.array(short),
  rows:z.array(engineRow).length(6)}).refine(report=>new Set(report.rows.map(r=>r.key)).size===6);
export type Inspection=z.infer<typeof inspection>;
export type EngineRow=z.infer<typeof engineRow>;
export type CatalogView=Partial<Record<Bundle,{size:number;arch:string;sha256:string;local:boolean;online:boolean;versions:Partial<Record<Engine,string>>}>>;
export type EngineInventory={
  devices:{name:string;host:string;port:number;username:string;fingerprint:string}[];
  nodes:{host:string;port:number;fingerprint:string;checkedAt:string;row:EngineRow;lastPushAt:string|null}[];
  catalog:CatalogView;alerts:Partial<Record<Engine,number>>;certificate:boolean;relayHost?:string;
};
export const phases:Record<string,string>={
  embedded:"从本站 Web 镜像读取安装包并校验",busy:"目标机正在变更引擎",
  connect:"正在校验主机指纹并建立 SSH 连接",prepare:"检查管理员权限及 Python 3",inspect:"读取服务、资源和任务状态",
  preflight:"检查系统依赖、冲突和剩余空间",transfer:"传输安装包",digest:"摘要校验通过，正在解包",
  lock:"等待当前检测批次结束",configure:"配置运行环境、规则和上报凭据",verify:"验证检测能力及回传鉴权",
  rollback:"正在回滚本次变更",restored:"已还原原有服务配置",done:"完成",
};
export type EngineEvent={step?:string;message?:string;error?:string;report?:Inspection;proof?:string};
