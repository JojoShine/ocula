import { z } from "zod";

export const kinds = {https:"HTTPS",http:"HTTP",tcp:"TCP",icmp:"ICMP",snmp3:"SNMPv3",snmp2:"SNMPv2c"};
// Keep legacy SNMP formats readable, but expose and schedule only these checks.
export const enabledMonitorKinds:(keyof typeof kinds)[] = ["https","http","tcp","icmp"];
export const networkMonitorKinds = enabledMonitorKinds.filter(kind=>!kind.startsWith("http"));
export const monitorInput = z.object({
  kind:z.enum(["https","http","tcp","icmp","snmp3","snmp2"]),
  name:z.string().trim().min(1).max(100),
  host:z.string().trim().toLowerCase().max(253).regex(/^[a-z0-9][a-z0-9.-]*$/),
  port:z.number().int().min(0).max(65535),
  path:z.string().max(512).default(""),
  ifIndex:z.number().int().min(0).max(2147483647).default(0),
}).strict().refine(d=>
  (d.kind==="icmp" ? d.port===0 : d.port>0) &&
  (d.kind.startsWith("http") ? d.path.startsWith("/") && !d.path.startsWith("//") && !/[?#\\\s\x00-\x1f]/.test(d.path) : !d.path) &&
  (d.kind.startsWith("snmp") || !d.ifIndex)
);
export type MonitorInput = z.infer<typeof monitorInput>;
export function monitorBinding(d:{kind:string;host:string;port:number;ifIndex:number}) {
  return JSON.stringify(["snmp",d.kind,d.host,d.port,d.ifIndex]);
}
export type CheckMetrics = {
  expires?:string; status?:number; uptime?:number; sysName?:string; interfaces?:number;
  iface?:string; state?:number; rx?:string; tx?:string; rxBps?:number; txBps?:number;
  inErrors?:number; outErrors?:number;
};
export type Check = {at:string;ok:boolean;ms:number;message:string;metrics:CheckMetrics};
export type Monitor = MonitorInput & {id:string;paused:boolean;checks:Check[];total:number;success:number;avgMs:number|null};
export function checkState(rows:{at:Date;ok:boolean}[]) {
  const consecutive = (n:number,ok:boolean) => rows.length>=n && rows.slice(0,n).every((row,i)=>
    row.ok===ok && (!i || +rows[i-1].at- +row.at<=120000));
  if (consecutive(3,false)) return "open";
  if (consecutive(2,true)) return "recover";
}
export function snmpRate(before:string|undefined,after:string|undefined,seconds:number) {
  if (!before || !after || seconds<=0 || seconds>120) return;
  const delta = BigInt(after)-BigInt(before);
  if (delta>=0n) return Number(delta)/seconds;
}
