import { z } from "zod";

export const kinds = {https:"HTTPS",http:"HTTP",tcp:"TCP",icmp:"ICMP",snmp3:"SNMPv3",snmp2:"SNMPv2c"};
// Keep legacy SNMP formats readable, but expose and schedule only these checks.
export const enabledMonitorKinds:(keyof typeof kinds)[] = ["https","http","tcp","icmp"];
export const networkMonitorKinds = enabledMonitorKinds.filter(kind=>!kind.startsWith("http"));
export const monitorConfig = z.object({
  method: z.enum(["GET", "HEAD", "POST"]).default("GET"),
  query: z.string().max(512).regex(/^[^\r\n\x00-\x1f]*$/).default(""),
  headers: z.record(z.string().min(1).max(64).regex(/^[a-zA-Z0-9-]+$/), z.string().max(512).regex(/^[^\r\n\x00-\x1f]*$/)).refine(h => Object.keys(h).length <= 8).default({}),
  body: z.string().max(2048).default(""),
  expectStatus: z.string().max(64).regex(/^[0-9,\-\s]*$/).default(""),
  expectBody: z.string().max(200).default(""),
  jsonPath: z.string().max(128).regex(/^[a-zA-Z0-9_.-]*$/).default(""),
  jsonValue: z.string().max(128).default(""),
  followRedirect: z.boolean().default(false),
  maxLatencyMs: z.number().int().min(100).max(30000).optional(),
  tlsWarnDays: z.number().int().min(1).max(90).optional(),
}).strict();
export type MonitorConfig = z.infer<typeof monitorConfig>;
export function parseMonitorConfig(raw: unknown): MonitorConfig {
  const parsed = monitorConfig.safeParse(raw && typeof raw === "object" ? raw : {});
  return parsed.success ? parsed.data : monitorConfig.parse({});
}
export function statusMatches(status: number, expectStatus: string): boolean {
  const spec = expectStatus.trim();
  if (!spec) return status >= 200 && status < 400;
  for (const part of spec.split(",").map(s => s.trim()).filter(Boolean)) {
    const range = part.match(/^(\d{3})-(\d{3})$/);
    if (range) {
      if (status >= Number(range[1]) && status <= Number(range[2])) return true;
    } else if (/^\d{3}$/.test(part) && status === Number(part)) {
      return true;
    }
  }
  return false;
}
export function extractJsonPath(data: unknown, path: string): unknown {
  let cur: unknown = data;
  for (const seg of path.split(".").filter(Boolean)) {
    if (cur === null || typeof cur !== "object") return undefined;
    if (Array.isArray(cur)) {
      const idx = Number(seg);
      if (!Number.isInteger(idx) || idx < 0 || idx >= cur.length) return undefined;
      cur = cur[idx];
    } else {
      cur = (cur as Record<string, unknown>)[seg];
    }
  }
  return cur;
}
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
  expires?:string; status?:number; daysLeft?:number; tlsWarn?:boolean; slow?:boolean;
  uptime?:number; sysName?:string; interfaces?:number;
  iface?:string; state?:number; rx?:string; tx?:string; rxBps?:number; txBps?:number;
  inErrors?:number; outErrors?:number;
};
export type Check = {at:string;ok:boolean;ms:number;message:string;metrics:CheckMetrics};
export type Monitor = MonitorInput & {id:string;paused:boolean;config?:MonitorConfig;checks:Check[];total:number;success:number;avgMs:number|null};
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
