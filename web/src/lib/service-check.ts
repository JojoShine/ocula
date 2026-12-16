import { execFile } from "node:child_process";
import { lookup } from "node:dns/promises";
import { get as httpGet } from "node:http";
import { get as httpsGet } from "node:https";
import { createConnection, BlockList } from "node:net";
import { TLSSocket } from "node:tls";
import { promisify } from "node:util";
import type { ServiceMonitor } from "@prisma/client";
import * as snmp from "net-snmp";
import { z } from "zod";
import { monitorBinding, type CheckMetrics, type MonitorInput } from "./availability";
import { unsealBoundCredential } from "./ssh-monitor";

export function allowedHosts() {
  return (process.env.OCULA_MONITOR_HOSTS ?? "").toLowerCase().split(",").map(s=>s.trim()).filter(Boolean);
}

const blocked = new BlockList();
blocked.addSubnet("169.254.0.0",16);
blocked.addSubnet("0.0.0.0",8);
blocked.addSubnet("224.0.0.0",3);
blocked.addAddress("100.100.100.200");

type CheckTarget = Pick<ServiceMonitor,"kind"|"host"|"port"|"path"|"ifIndex"|"sealed">;
type Result = {ok:boolean;message:string;metrics:CheckMetrics};
const fail = (message:string):Result=>({ok:false,message,metrics:{}});
const timeout = 5000;

function web(d:CheckTarget,address:string):Promise<Result> {
  return new Promise((resolve,reject)=>{
    const get = d.kind==="https" ? httpsGet : httpGet;
    const req = get({
      host:d.host,port:d.port,path:d.path,agent:false,family:4,
      lookup:(_name,_opts,done)=>done(null,address,4),
      signal:AbortSignal.timeout(timeout),
    },res=>{
      const status = res.statusCode ?? 0;
      const expires = res.socket instanceof TLSSocket ? res.socket.getPeerCertificate().valid_to : undefined;
      // Only status and certificate metadata are needed. Never follow a redirect.
      res.destroy();
      resolve({ok:status>=200 && status<400,message:"HTTP "+status,metrics:expires?{status,expires}: {status}});
    });
    req.on("error",reject);
  });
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

async function run(d:CheckTarget):Promise<Result> {
  if (!allowedHosts().includes(d.host)) return fail("目标已移出监控授权范围");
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

export async function checkService(d:CheckTarget) {
  const start = performance.now();
  let result:Result;
  try { result = await run(d); }
  catch (e) {
    const code = (e as NodeJS.ErrnoException)?.code;
    result = fail(code==="ENOTFOUND" || code==="EAI_AGAIN" ? "域名解析失败" :
      code==="CERT_HAS_EXPIRED" ? "TLS 证书已过期" :
      d.kind.startsWith("snmp") ? "SNMP 读取失败，请检查通信、凭据及权限" :
      d.kind==="icmp" ? "未收到 ICMP 响应" : d.kind==="https" ? "连接超时或 TLS 校验失败" : "连接失败或超时");
  }
  return {...result,ms:Math.round(performance.now()-start),at:new Date()};
}
