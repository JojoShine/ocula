import { execFile } from "node:child_process";
import { lookup } from "node:dns/promises";
import { request as httpRequest } from "node:http";
import { request as httpsRequest } from "node:https";
import { createConnection, BlockList } from "node:net";
import { TLSSocket } from "node:tls";
import { promisify } from "node:util";
import type { PrismaClient, ServiceMonitor } from "@prisma/client";
import * as snmp from "net-snmp";
import { z } from "zod";
import { extractJsonPath, monitorBinding, parseMonitorConfig, statusMatches, type CheckMetrics, type MonitorConfig, type MonitorInput } from "./availability";
import { unsealBoundCredential } from "./ssh-monitor";

export function allowedHosts() {
  return (process.env.OCULA_MONITOR_HOSTS ?? "").toLowerCase().split(",").map(s=>s.trim()).filter(Boolean);
}

export type MonitorHostOption = { value: string; label: string; source: "asset" | "ssh" | "env" };
export async function resolveAllowedHostOptions(db: Pick<PrismaClient, "asset" | "sshDevice">): Promise<{ hosts: string[]; options: MonitorHostOption[] }> {
  const seen = new Map<string, MonitorHostOption>();
  const valid = /^[a-z0-9][a-z0-9.-]*$/;
  const [assets, devices] = await Promise.all([
    db.asset.findMany({
      where: { inventoryExcluded: false, status: "registered" },
      select: { host: true, serviceName: true },
      orderBy: { host: "asc" },
      take: 500,
    }),
    db.sshDevice.findMany({
      select: { host: true, name: true },
      orderBy: { host: "asc" },
      take: 500,
    }),
  ]);
  for (const a of assets) {
    const h = a.host.trim().toLowerCase();
    if (!h || !valid.test(h) || h.endsWith(".onion") || h.endsWith(".invalid") || seen.has(h)) continue;
    seen.set(h, { value: h, label: a.serviceName ? `${a.serviceName} · ${h}（已登记 API 资产）` : `${h}（已登记 API 资产）`, source: "asset" });
  }
  for (const d of devices) {
    const h = d.host.trim().toLowerCase();
    if (!h || !valid.test(h) || seen.has(h)) continue;
    seen.set(h, { value: h, label: `${d.name} · ${h}（主机设备）`, source: "ssh" });
  }
  for (const h of allowedHosts()) {
    if (!h || !valid.test(h) || seen.has(h)) continue;
    seen.set(h, { value: h, label: `${h}（环境变量授权）`, source: "env" });
  }
  const options = [...seen.values()].sort((a, b) => a.value.localeCompare(b.value));
  return { hosts: options.map(o => o.value), options };
}

export async function isHostAllowed(host: string, db?: Pick<PrismaClient, "asset" | "sshDevice">): Promise<boolean> {
  const h = host.trim().toLowerCase();
  if (!h || !/^[a-z0-9][a-z0-9.-]*$/.test(h)) return false;
  if (allowedHosts().includes(h)) return true;
  if (!db) return false;
  const [asset, ssh] = await Promise.all([
    db.asset.findFirst({ where: { host: h, inventoryExcluded: false, status: "registered" }, select: { id: true } }),
    db.sshDevice.findFirst({ where: { host: h }, select: { id: true } }),
  ]);
  return Boolean(asset || ssh);
}

const blocked = new BlockList();
blocked.addSubnet("169.254.0.0",16);
blocked.addSubnet("0.0.0.0",8);
blocked.addSubnet("224.0.0.0",3);
blocked.addAddress("100.100.100.200");

type CheckTarget = Pick<ServiceMonitor,"kind"|"host"|"port"|"path"|"ifIndex"|"sealed"> & { config?: unknown };
type Result = {ok:boolean;message:string;metrics:CheckMetrics};
const fail = (message:string, metrics:CheckMetrics={}):Result=>({ok:false,message,metrics});
const timeout = 5000;
const maxBodyBytes = 65536;
const forbiddenHeaders = new Set(["host","content-length","connection","transfer-encoding"]);

function sanitizeHeaders(raw: Record<string, string>) {
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(raw)) {
    if (!forbiddenHeaders.has(k.toLowerCase())) out[k] = v;
  }
  return out;
}

async function webOnce(kind:string, host:string, port:number, reqPath:string, address:string, cfg:MonitorConfig):Promise<{
  status:number; expires?:string; body:string; location?:string;
}> {
  return new Promise((resolve,reject)=>{
    const fn = kind==="https" ? httpsRequest : httpRequest;
    const headers = sanitizeHeaders(cfg.headers);
    if (!Object.keys(headers).some(k=>k.toLowerCase()==="user-agent")) headers["User-Agent"]="Ocula-HealthCheck/1.0";
    const hasBody = cfg.method==="POST" && cfg.body.length>0;
    const payload = hasBody ? Buffer.from(cfg.body,"utf8") : undefined;
    if (payload) {
      headers["Content-Length"] = String(payload.length);
      if (!Object.keys(headers).some(k=>k.toLowerCase()==="content-type")) headers["Content-Type"] = "application/json";
    }
    const needBody = Boolean(cfg.expectBody || cfg.jsonPath);
    const req = fn({
      method:cfg.method,
      host,port,path:reqPath,headers,agent:false,family:4,
      lookup:(_name,_opts,done)=>done(null,address,4),
      signal:AbortSignal.timeout(timeout),
    },res=>{
      const status = res.statusCode ?? 0;
      const expires = res.socket instanceof TLSSocket ? res.socket.getPeerCertificate().valid_to : undefined;
      const location = typeof res.headers.location === "string" ? res.headers.location : undefined;
      if (!needBody || cfg.method==="HEAD" || (cfg.followRedirect && status>=300 && status<400 && location)) {
        res.destroy();
        resolve({status,expires,body:"",location});
        return;
      }
      const chunks:Buffer[]=[];
      let size=0;
      res.on("data",(chunk:Buffer)=>{
        if (size<maxBodyBytes) {
          const take = chunk.subarray(0, maxBodyBytes-size);
          chunks.push(take);
          size+=take.length;
        }
        if (size>=maxBodyBytes) res.destroy();
      });
      const finish=()=>resolve({status,expires,body:Buffer.concat(chunks).toString("utf8"),location});
      res.once("end",finish);
      res.once("close",finish);
      res.once("error",reject);
    });
    req.on("error",reject);
    if (payload) req.write(payload);
    req.end();
  });
}

async function web(d:CheckTarget, initialAddress:string, allowedSet?:Set<string>):Promise<Result> {
  const cfg = parseMonitorConfig(d.config);
  const cleanQuery = cfg.query.replace(/^\?+/,"");
  let kind = d.kind, host = d.host, port = d.port;
  let reqPath = cleanQuery ? `${d.path}?${cleanQuery}` : d.path;
  let address = initialAddress;
  let hop = 0;
  let resp = await webOnce(kind, host, port, reqPath, address, cfg);
  while (cfg.followRedirect && resp.status>=300 && resp.status<400 && resp.location && hop<3) {
    hop++;
    let next:URL;
    try { next = new URL(resp.location, `${kind}://${host}:${port}${reqPath}`); }
    catch { return fail(`HTTP ${resp.status} · 重定向地址无效`,{status:resp.status}); }
    if (next.protocol!=="http:" && next.protocol!=="https:") return fail("不支持的重定向协议",{status:resp.status});
    const nextHost = next.hostname.toLowerCase();
    if (nextHost!==d.host && !(allowedSet?.has(nextHost) || allowedHosts().includes(nextHost))) {
      return fail(`重定向目标 ${nextHost} 未在授权范围`,{status:resp.status});
    }
    const resolved = await lookup(nextHost,{family:4});
    if (blocked.check(resolved.address)) return fail("重定向目标地址受限",{status:resp.status});
    kind = next.protocol==="https:" ? "https" : "http";
    host = nextHost;
    port = next.port ? Number(next.port) : kind==="https" ? 443 : 80;
    reqPath = next.pathname + next.search;
    address = resolved.address;
    resp = await webOnce(kind, host, port, reqPath, address, {...cfg,method:cfg.method==="POST"?"GET":cfg.method,body:""});
  }
  const metrics:CheckMetrics = {status:resp.status};
  if (resp.expires) {
    metrics.expires = resp.expires;
    const daysLeft = Math.ceil((Date.parse(resp.expires) - Date.now()) / 86400000);
    if (Number.isFinite(daysLeft)) {
      metrics.daysLeft = daysLeft;
      const warnDays = cfg.tlsWarnDays ?? 15;
      metrics.tlsWarn = daysLeft <= warnDays;
    }
  }
  if (!statusMatches(resp.status, cfg.expectStatus)) {
    return fail(`HTTP ${resp.status}（预期 ${cfg.expectStatus.trim() || "200-399"}）`, metrics);
  }
  if (cfg.expectBody && !resp.body.includes(cfg.expectBody)) {
    return fail(`HTTP ${resp.status} · 响应正文未包含关键字`, metrics);
  }
  if (cfg.jsonPath) {
    let parsed:unknown;
    try { parsed = JSON.parse(resp.body); }
    catch { return fail(`HTTP ${resp.status} · 响应非有效 JSON`, metrics); }
    const val = extractJsonPath(parsed, cfg.jsonPath);
    if (val === undefined) return fail(`HTTP ${resp.status} · JSON 缺少字段 ${cfg.jsonPath}`, metrics);
    if (cfg.jsonValue !== "" && String(val) !== cfg.jsonValue) {
      return fail(`HTTP ${resp.status} · JSON ${cfg.jsonPath}=${String(val).slice(0,40)}（预期 ${cfg.jsonValue}）`, metrics);
    }
  }
  if (metrics.daysLeft !== undefined && metrics.daysLeft <= 0) {
    return fail("TLS 证书已过期", metrics);
  }
  return {ok:true, message:hop>0?`HTTP ${resp.status}（重定向 ${hop} 次）`:`HTTP ${resp.status}`, metrics};
}

const user = z.object({name:z.string().min(1).max(32),authKey:z.string().min(8).max(128),privKey:z.string().min(8).max(128)});
export function readCredential(d:MonitorInput|CheckTarget,sealed:string) {
  const raw = unsealBoundCredential(monitorBinding(d),sealed);
  return d.kind==="snmp3" ? user.parse(JSON.parse(raw)) : z.string().min(1).max(128).parse(raw);
}

async function readSnmp(d:CheckTarget,address:string):Promise<Result> {
  const credential = readCredential(d,d.sealed!);
  const options = {port:d.port,timeout:2400,retries:0};
  const session = typeof credential==="string"
    ? snmp.createSession(address,credential,{...options,version:snmp.Version2c})
    : snmp.createV3Session(address,{...credential,level:snmp.SecurityLevel.authPriv,
        authProtocol:snmp.AuthProtocols.sha256,privProtocol:snmp.PrivProtocols.aes},options);
  const index = d.ifIndex;
  const base = "1.3.6.1.2.1.";
  const table = "2.2.1.";
  const fields = ["1.3.0","1.5.0","2.1.0"];
  if (index) fields.push(...[2,8,14,20].map(n=>table+n+"."+index),
    "31.1.1.1.6."+index,"31.1.1.1.10."+index,table+"10."+index,table+"16."+index);
  let timer:NodeJS.Timeout|undefined;
  try {
    const rows = await new Promise<snmp.Varbind[]>((resolve,reject)=>{
      timer = setTimeout(()=>reject(new Error("timeout")),timeout);
      session.get(fields.map(f=>base+f),(err,values)=>err || !values ? reject(err) : resolve(values));
    });
    const value = (i:number) => rows[i] && !snmp.isVarbindError(rows[i]) ? rows[i].value : undefined;
    const numeric = (i:number) => {
      const n = Number(value(i));
      return Number.isFinite(n) ? n : undefined;
    };
    function counter(i:number) {
      const n = value(i);
      if (Buffer.isBuffer(n)) return n.length ? BigInt("0x"+n.toString("hex")).toString() : undefined;
      return n!==undefined && /^\d+$/.test(String(n)) ? String(n) : undefined;
    }
    const uptime = numeric(0);
    if (uptime===undefined) return fail("未取得 SNMP 运行时间，请核对只读权限");
    const metrics:CheckMetrics = {uptime:uptime/100,sysName:value(1)?.toString().slice(0,128),interfaces:numeric(2)};
    if (index) Object.assign(metrics,{iface:value(3)?.toString().slice(0,100),state:numeric(4),
      inErrors:numeric(5),outErrors:numeric(6),rx:counter(7)??counter(9),tx:counter(8)??counter(10)});
    return index && metrics.state!==1
      ? {ok:false,message:metrics.state===undefined?"接口不存在或未授权":"接口未运行",metrics}
      : {ok:true,message:index?"接口运行正常":"SNMP 响应正常",metrics};
  } finally {
    clearTimeout(timer);
    session.close();
  }
}

async function run(d:CheckTarget, options?: { db?: Pick<PrismaClient, "asset" | "sshDevice">; skipAuthCheck?: boolean }):Promise<Result> {
  if (!options?.skipAuthCheck) {
    const okHost = await isHostAllowed(d.host, options?.db);
    if (!okHost) return fail("目标未在资产清单或监控授权范围内");
  }
  const {address} = await lookup(d.host,{family:4});
  if (blocked.check(address)) return fail("不支持此地址");
  if (d.kind.startsWith("http")) return web(d,address);
  if (d.kind==="tcp") {
    await new Promise<void>((resolve,reject)=>{
      const socket = createConnection({host:address,port:d.port,signal:AbortSignal.timeout(timeout)});
      socket.once("error",reject);
      socket.once("connect",()=>{socket.destroy();resolve();});
    });
    return {ok:true,message:"TCP 连接成功",metrics:{}};
  }
  if (d.kind==="icmp") {
    await promisify(execFile)("ping",["-n","-c","1",address],{timeout,maxBuffer:4096});
    return {ok:true,message:"收到 ICMP 响应",metrics:{}};
  }
  return readSnmp(d,address);
}

export async function checkService(d:CheckTarget, options?: { db?: Pick<PrismaClient, "asset" | "sshDevice">; skipAuthCheck?: boolean }) {
  const start = performance.now();
  let result:Result;
  try { result = await run(d, options); }
  catch (e) {
    const code = (e as NodeJS.ErrnoException)?.code;
    result = fail(code==="ENOTFOUND" || code==="EAI_AGAIN" ? "域名解析失败" :
      code==="CERT_HAS_EXPIRED" ? "TLS 证书已过期" :
      d.kind.startsWith("snmp") ? "SNMP 读取失败，请检查通信、凭据及权限" :
      d.kind==="icmp" ? "未收到 ICMP 响应" : d.kind==="https" ? "连接超时或 TLS 校验失败" : "连接失败或超时");
  }
  const ms = Math.round(performance.now()-start);
  const cfg = d.kind?.startsWith("http") ? parseMonitorConfig(d.config) : undefined;
  if (result.ok && cfg?.maxLatencyMs && ms > cfg.maxLatencyMs) {
    result = { ok: false, message: `响应耗时过慢（${ms} ms > ${cfg.maxLatencyMs} ms）`, metrics: { ...result.metrics, slow: true } };
  }
  return {...result,ms,at:new Date()};
}
