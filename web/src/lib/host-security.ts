import {z} from "zod";

const changed=z.number().int().min(0).max(1).optional();
const count=z.number().int().min(0).max(1_000_000).optional();
const logCount=z.number().int().min(0).max(1_000_000);
const nginxLogs=z.object({nginxTimeout:logCount,nginxRefused:logCount,nginxBroken:logCount}).strict();
export const nginxMetrics=Object.keys(nginxLogs.shape);
export const serviceLogs=z.object({
  nginx:nginxLogs.nullish(),
  docker:z.object({dockerCrash:logCount,dockerMemory:logCount,dockerDB:logCount}).strict().nullish(),
  read:logCount.max(64).optional(),total:logCount.optional(),
  containers:z.array(z.string().regex(/^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,95}$/)).max(8).optional(),
}).strict().refine(v=>!v.docker || v.read!==undefined && v.total!==undefined && v.read<=v.total);
export const serviceLabels={
  nginxTimeout:"Nginx 上游超时",nginxRefused:"Nginx 上游连接失败",nginxBroken:"Nginx 上游响应异常",
  dockerCrash:"容器程序异常",dockerMemory:"容器内存不足",dockerDB:"容器数据库连接异常",
};
export const hostSecurity=z.object({
  sshFailures:count,sudoDenied:count,oomKills:count,serviceFailures:count,diskErrors:count,
  logSource:z.number().int().min(1).max(3).optional(),
  tempPid:z.number().int().min(0).max(4_194_304).optional(),
  passwdChanged:changed,sudoersChanged:changed,sshdChanged:changed,cronChanged:changed,rootKeysChanged:changed,
}).strict();
export const logSources=["","/var/log/syslog","/var/log/messages","journald"];
export const logLabels={
  sudoDenied:"sudo 授权被拒",oomKills:"内存不足终止进程",serviceFailures:"系统服务失败",diskErrors:"磁盘读写错误",
};
export const fileLabels={
  passwdChanged:"/etc/passwd",sudoersChanged:"/etc/sudoers",sshdChanged:"/etc/ssh/sshd_config",
  cronChanged:"/etc/crontab",rootKeysChanged:"/root/.ssh/authorized_keys",
};
export const windowsAlerts={
  failedLogons:"Windows 登录密集失败",defender:"Defender 检测或保护异常",auditCleared:"Windows 安全日志已清除",
  groupChanges:"Windows 安全组新增成员",accountChanges:"Windows 账号变更",
};
export const securityLabels={
  sshFailures:"SSH 认证密集失败",tempPid:"临时目录程序运行",
  ...fileLabels,...logLabels,
};
type Signal=keyof typeof securityLabels;
export const securityKeys=Object.keys(securityLabels) as Signal[];
export const windowsAlertKeys=Object.keys(windowsAlerts) as (keyof typeof windowsAlerts)[];
export const alertKeys=[...windowsAlertKeys,...securityKeys,...Object.keys(serviceLabels) as (keyof typeof serviceLabels)[]];
export const securityLimit=(key:typeof alertKeys[number])=>key==="dockerCrash"||key==="dockerMemory"?1:key in serviceLabels?3:key==="sshFailures"||key==="failedLogons"?10:key==="sudoDenied"||key==="serviceFailures"?3:1;

export function securityDetail(metric:string,value:number|null) {
  const win=windowsAlertKeys.find(k=>k===metric);
  if(win)return "近 5 分钟 "+windowsAlerts[win]+" "+value+" 次，请核对 Windows 事件日志";
  const service=Object.keys(serviceLabels).find(k=>k===metric) as keyof typeof serviceLabels|undefined;
  if(service)return "近 5 分钟 "+serviceLabels[service]+" "+value+" 次，请核对服务日志";
  const key=securityKeys.find(k=>k===metric);
  if(!key)return;
  if(key==="sshFailures")return "近 5 分钟 SSH 认证失败 "+value+" 次，请核对登录记录";
  if(Object.hasOwn(logLabels,key))return "近 5 分钟 "+securityLabels[key]+" "+value+" 次，请核对系统日志";
  if(key==="tempPid")return "近 5 分钟发现临时目录程序 · PID "+value+"，请核对进程来源";
  return "近 10 分钟 "+securityLabels[key]+" 有变更，请核对运维记录";
}
