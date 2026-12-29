"use client";

import {useEffect,useState} from "react";
import {apiFetch} from "@/lib/ui-types";
import type {Review} from "@/lib/review";
import {fileLabels,logLabels,logSources,securityKeys,securityLabels,securityDetail,securityLimit} from "@/lib/host-security";
import { ArchivedLogs, LogEvidence } from "./LogEvidence";
import { HostTagList } from "./HostTags";
import type { DeviceRow } from "@/lib/ssh-device";
import { AlertTriangle, ArrowDown, ArrowUp, ChevronRight, Cpu, HardDrive, MemoryStick, Server, type LucideIcon } from "lucide-react";
import type { AgentNodeDTO, PaginationMeta } from "@/lib/ui-types";
import { hostSnapshot, systemLabel, usage, type HostSystem } from "@/lib/host-metrics";
import type { HostAdvisorySummary, HostSoftwareAudit } from "@/lib/host-advisories";
import { appPath } from "@/lib/app-path";
import { storageRows } from "@/lib/host-storage";

const panel = "rounded-xl border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900";
const muted = "text-xs text-slate-500 dark:text-slate-400";
const value = (n?: number, unit = "") => n === undefined ? "—" : n.toLocaleString("zh-CN", { maximumFractionDigits: 2 }) + unit;
const capacity = (n?: number) => n === undefined ? "—" : value(n / 2 ** 30, " GiB");
function shortCapacity(bytes?: number) {
  if (bytes === undefined) return "—";
  const unit = bytes >= 2 ** 40 ? 4 : bytes >= 2 ** 30 ? 3 : 2;
  return value(Math.round(bytes / 1024 ** unit * 10) / 10, " " + ["MiB", "GiB", "TiB"][unit - 2]);
}

export function rate(bytes?: number, network = false) {
  if (bytes === undefined) return "—";
  const units = network ? ["bps", "Kbps", "Mbps", "Gbps"] : ["B/s", "KiB/s", "MiB/s", "GiB/s"];
  const base = network ? 1000 : 1024;
  let n = bytes * (network ? 8 : 1), i = 0;
  while (n >= base && i < units.length - 1) { n /= base; i++; }
  return value(n, " " + units[i]);
}

function Meter({ icon: Icon, title, pct, detail }: { icon: LucideIcon; title: string; pct?: number; detail: string }) {
  return <div className={panel}>
    <h3 className="flex items-center gap-2 text-sm"><Icon size={16} />{title}</h3>
    <div className="my-3 text-3xl font-semibold">{value(pct, "%")}</div>
    <div className="mb-3 h-1.5 overflow-hidden rounded bg-slate-100 dark:bg-slate-800">
      {pct !== undefined && <div className="h-full bg-cyan-500" style={{ width: pct + "%" }} />}
    </div>
    <div className={muted}>{detail}</div>
  </div>;
}

function Readings({ title, rows }: { title: string; rows: [string, string][] }) {
  return <div className={panel}>
    <h3 className="mb-4 font-medium">{title}</h3>
    <dl className="space-y-3">{rows.map(([label, text]) =>
      <div key={label} className="flex flex-wrap items-center justify-between gap-2">
        <dt className={muted}>{label}</dt><dd className="text-sm font-semibold">{text}</dd>
      </div>)}</dl>
  </div>;
}

function SummaryMeter({ title, pct, color, total }: { title: string; pct?: number; color: string; total: string }) {
  return <span className="min-w-0">
    <span className={"block " + muted}>{title}</span>
    <strong className="block text-sm 2xl:text-lg">{value(pct, "%")}</strong>
    <span className="mt-1 block h-1 overflow-hidden rounded-full bg-slate-100 dark:bg-slate-800">
      {pct !== undefined && <span className={"block h-full rounded-full " + color} style={{ width: pct + "%" }} />}
    </span>
    <span className={"mt-1 block " + muted}>{total}</span>
  </span>;
}

export type HostPage = {
  publicKey: string | null;
  availableTags: string[];
  availableSystems: string[];
  riskHostCount?: number;
  devices: (DeviceRow & {hostTags:string[]; softwareAudit?: HostSoftwareAudit | null; advisory?: HostAdvisorySummary})[];
  agents: (Pick<AgentNodeDTO, "id" | "name" | "status" | "version" | "online" | "hostFresh" | "statsJson"> & {logEvidence?:boolean;hostTags:string[]; softwareAudit?: HostSoftwareAudit | null; advisory?: HostAdvisorySummary})[];
  sshCount: number;
  pagination: PaginationMeta;
};

export function monitoredHosts(data: HostPage) {
  return [
    ...data.devices.map(d => ({
      device:d, tags:d.hostTags, id:"ssh-"+d.id, name:d.name, source:"SSH · " + d.host, received:Date.parse(d.sampledAt),
      host:d.snapshot, fresh:d.fresh, status:d.lastError?(d.paused?"连接异常 · 已暂停":"连接异常 · 上次快照"):d.paused?"监控已暂停":d.fresh?"SSH 采集正常":"快照已过期",
      advisory:d.advisory, softwareAudit:d.softwareAudit ?? null,
    })),
    ...data.agents.flatMap(agent => {
      const host = hostSnapshot(agent.statsJson);
      const fresh = agent.online && agent.hostFresh;
      return host && agent.status === "active" ? [{
        device:undefined, logEvidence:agent.logEvidence, tags:agent.hostTags, id:"agent-"+agent.id, name:agent.name, source:"探针 v"+agent.version+(host.interfaceIp?" · "+host.interfaceIp:""), received:agent.statsJson?.hostReceivedAt,
        host, fresh, status:fresh?"探针在线":agent.online?"主机指标已过期":"心跳超时 · 上次快照",
        advisory:agent.advisory, softwareAudit:agent.softwareAudit ?? null,
      }] : [];
    }),
  ];
}

type Item = ReturnType<typeof monitoredHosts>[number];

type Filesystem = { path:string; total?:number; used?:number; available?:number };

function StorageUsage({fs,mounted}:{fs?:Filesystem;mounted:boolean}) {
  const pct = usage(fs?.used,fs?.total);
  if (!mounted) return <td colSpan={4} className={muted+" text-center"}>—</td>;
  return <>
    <td className="whitespace-nowrap pr-4 text-right">{shortCapacity(fs?.total)}</td>
    <td className="whitespace-nowrap pr-4 text-right">{shortCapacity(fs?.used)}</td>
    <td className="whitespace-nowrap pr-4 text-right">{shortCapacity(fs?.available)}</td>
    <td className="min-w-28">
      {pct === undefined ? <span className={muted}>未采集</span> : <>
        <div className="text-right font-medium">{value(pct,"%")}</div>
        <div className="mt-1 h-1.5 overflow-hidden rounded-full bg-slate-100 dark:bg-slate-800">
          <div className={"h-full rounded-full "+(pct>=90?"bg-rose-500":pct>=80?"bg-amber-500":"bg-teal-500")}
            style={{width:pct+"%"}}/>
        </div>
      </>}
    </td>
  </>;
}

function StorageDetail({host}:{host:Item["host"]}) {
  const rows=storageRows(host.blockLayout);
  const v=host.values;
  const filesystems=new Map<string,Filesystem>();
  const root=host.osId==="windows"?host.disk:"/";
  if (v.rootTotal) filesystems.set(root,{path:root,total:v.rootTotal,used:v.rootUsed,available:v.rootAvailable});
  for (const m of host.mounts??[]) filesystems.set(m.path,m);
  const unlinked=[...filesystems.values()].filter(m=>!rows.some(row=>row.mount===m.path));
  const line="border-t border-slate-200 dark:border-slate-800";
  return <section className={panel}>
    <h3 className="flex items-center gap-2 font-medium"><HardDrive size={16}/>磁盘与挂载</h3>
    {!rows.length && host.osId!=="windows" && <p className={muted+" mt-2"}>本次快照未包含磁盘与分区信息，无法判断设备的分区状态。</p>}
    {(rows.length>0 || unlinked.length>0) && <div className="mt-3 overflow-x-auto">
      <table aria-label="磁盘、分区与挂载目录" className="w-full text-left text-sm tabular-nums">
        <thead className={muted}><tr>{["设备","类型","设备容量","文件系统","挂载目录 / 状态","文件系统容量","已用","可用","使用率"].map((label,i)=>
          <th key={label} className={"whitespace-nowrap py-2 font-normal "+(i===8?"text-right":i>=5?"pr-4 text-right":"pr-4")}>{label}</th>)}</tr></thead>
        <tbody>
          {rows.map(r=><tr key={r.key} className={line}>
            <td className="min-w-32 py-3 pr-4">
              <div className={r.depth>1?"pl-8":r.depth?"pl-4":""}>
                <span className="font-mono [overflow-wrap:anywhere]">{r.depth>0?"└ ":""}{r.name}</span>
                {r.parentNames.length>1 && <div className={muted}>来自 {r.parentNames.join("、")}</div>}
              </div>
            </td>
            <td className="whitespace-nowrap pr-4">{r.type==="disk"?"磁盘":r.type==="part"?"分区":r.type==="lvm"?"LVM 逻辑卷":r.type}</td>
            <td className="whitespace-nowrap pr-4">{shortCapacity(r.size)}</td>
            <td className="pr-4">{r.fs || "—"}</td>
            <td className="min-w-36 pr-4">{r.mount.startsWith("/")?<span className="font-mono text-cyan-700 [overflow-wrap:anywhere] dark:text-cyan-300">{r.type==="disk"?"整盘 → ":""}{r.mount}</span>:r.state}</td>
            <StorageUsage fs={filesystems.get(r.mount)} mounted={r.mount.startsWith("/")}/>
          </tr>)}
          {unlinked.map(m=><tr key={"mount:"+m.path} className={line}>
            <td colSpan={4} className={muted+" py-3"}>{host.osId==="windows"?"本地固定盘":"未关联设备"}</td>
            <td className="min-w-36 pr-4 font-mono text-cyan-700 [overflow-wrap:anywhere] dark:text-cyan-300">{m.path}</td>
            <StorageUsage fs={m} mounted/>
          </tr>)}
        </tbody>
      </table>
    </div>}
    <p className={muted+" mt-3"}>使用率按已用空间占文件系统容量的比例计算。可用空间不含系统预留空间。磁盘、分区和逻辑卷的容量不能相加。</p>
  </section>;
}

const systemIcons = new Map([
  ["ubuntu","ubuntu.svg"],["debian","debian.svg"],["centos","centos.svg"],["rocky","rockylinux.svg"],
  ["kylin","kylin.ico"],["kylinos","kylin.ico"],
]);

function SystemInfo({host}:{host:HostSystem}) {
  const icon=systemIcons.get(host.osId ?? "");
  return <span className="flex w-full min-w-0 flex-wrap items-center gap-x-2.5 gap-y-1 text-slate-700 dark:text-slate-200 [container-type:inline-size]">
    <span className="inline-flex min-w-0 items-center gap-1.5 text-[13px] leading-5">
      {icon ? <img src={appPath("/os/"+icon)} alt="" width={18} height={18} className="block h-[18px] w-[18px] shrink-0 object-contain"/> :
        <Server size={16} className="shrink-0 text-slate-500" aria-hidden/>}
      <span className="[overflow-wrap:anywhere]">{systemLabel(host)}</span>
    </span>
    {host.osId!=="windows"&&<span className="inline-flex min-w-0 items-center gap-1.5 text-xs text-slate-600 dark:text-slate-300 [@container(max-width:22rem)]:basis-full [@container(min-width:22.01rem)]:border-l [@container(min-width:22.01rem)]:pl-2.5 border-slate-200 dark:border-slate-700">
      <Cpu size={15} className="shrink-0 text-slate-500 dark:text-slate-400" aria-hidden/>
      <span className="shrink-0 text-slate-500 dark:text-slate-400">内核</span>
      <span className="[overflow-wrap:anywhere]">{host.kernel || "未采集"}</span>
    </span>}
  </span>;
}

function HostReview({agent}:{agent:string}){
  const [rows,set]=useState<Review[]|null>();
  useEffect(()=>{
    const controller=new AbortController();
    apiFetch<{rows:Review[]}>("/api/v1/review?agent="+encodeURIComponent(agent),{signal:controller.signal})
      .then(data=>set(data.rows.filter(r=>r.state==="pending"||r.state==="linked"))).catch(()=>{if(!controller.signal.aborted)set(null)});
    return ()=>controller.abort();
  },[agent]);
  return <div className={muted}>历史风险 · {rows===undefined?"读取中…":!rows?"状态未知":!rows.length?"暂无待复核风险":rows.map(r=>
    <span key={r.id}>{r.title}（{r.links.length?"已关联事件":"仍待复核"}） </span>)} · 可在风险研判按主机名查询</div>;
}

export function HostMetrics({ item, onSelect }: { item: Item; onSelect?: () => void }) {
  const {id, name, source, status, received, host, fresh} = item;
  const win=host.osId==="windows";
  const inv="windowsInventory" in host ? host.windowsInventory : undefined;
  const channels="windowsEvents" in host ? host.windowsEvents : undefined;
  const logs="serviceLogs" in host?host.serviceLogs:undefined;
  const security="security" in host?host.security:undefined;
  const evidence="logEvidence" in item && item.logEvidence;
  const findings=securityKeys.filter(k=>(security?.[k]??0)>=securityLimit(k));
  const missing=securityKeys.filter(k=>security?.[k]===undefined);
  const coverage=securityKeys.length-missing.length;
  const securityStatus=!coverage?"暂无可用检测数据"
    :findings.length?`${findings.length} 项达到告警阈值`
    :missing.length||securityKeys.some(k=>security?.[k])?"已采集项均未达到告警阈值"
    :"本次采样未发现异常";
  const v = host.values;
  const memUsed = v.memTotal !== undefined && v.memAvailable !== undefined ? v.memTotal - v.memAvailable : undefined;
  const memory = usage(memUsed, v.memTotal);
  const disk = usage(v.rootUsed, v.rootTotal);
  const time = typeof received === "number" ? new Date(received).toLocaleString("zh-CN", { timeZone: "Asia/Shanghai" }) : "未知";
  const badge = <span className={"inline-flex items-center gap-1.5 rounded-full px-2 py-1 text-xs " + (fresh
    ? "bg-emerald-50 text-emerald-700 dark:bg-emerald-950 dark:text-emerald-300"
    : "bg-amber-50 text-amber-700 dark:bg-amber-950 dark:text-amber-300")}>
    <span className="h-1.5 w-1.5 rounded-full bg-current" />{status}
  </span>;
  if (onSelect) return <button type="button" id={id}
    className="flex min-w-0 flex-col gap-3 rounded-xl border border-slate-200 bg-white p-4 text-left text-sm transition hover:border-cyan-500 focus-visible:outline focus-visible:outline-2 focus-visible:outline-cyan-500 dark:border-slate-800 dark:bg-slate-900"
    onClick={onSelect}>
    <span className="space-y-1">
      <span className="flex flex-wrap items-start justify-between gap-2">
        <span className="flex min-w-0 grow basis-40 items-start gap-2">
          <Server size={18} className="mt-1 shrink-0 text-cyan-600"/>
          <strong className="min-w-0 whitespace-normal text-base [overflow-wrap:anywhere]" title={name}>{name}</strong>
        </span>
        <span className="shrink-0">{badge}</span>
      </span>
      <span className={muted+" flex items-start justify-between gap-2"}>
        <span className="min-w-0 [overflow-wrap:anywhere]" title={source}>{source}</span>
        <span className="shrink-0">{win?"进程 "+value(v.processes):"TCP "+value(v.tcp)}</span>
      </span>
    </span>
    <SystemInfo host={host}/>
    {item.advisory && item.advisory.total > 0 && <span
      title={item.advisory.topTitle ?? undefined}
      className={"flex min-w-0 items-center gap-1.5 rounded-lg px-2.5 py-1.5 text-xs font-medium " + (item.advisory.highest === "critical" || item.advisory.highest === "high"
        ? "bg-rose-50 text-rose-700 dark:bg-rose-950/60 dark:text-rose-300"
        : "bg-amber-50 text-amber-800 dark:bg-amber-950/60 dark:text-amber-300")}>
      <AlertTriangle size={14} className="shrink-0"/>
      <span className="truncate">{item.advisory.groupCount} 组升级提醒 · {item.advisory.topTitle}</span>
    </span>}
    <span className="grid grid-cols-3 gap-2 2xl:gap-3">
      <SummaryMeter title="CPU" pct={v.cpuPct} color="bg-cyan-500" total={value(v.cores, " 核")}/>
      <SummaryMeter title="内存" pct={memory} color="bg-indigo-400" total={shortCapacity(v.memTotal)}/>
      <SummaryMeter title={win?"系统盘 "+host.disk:"根目录 /"} pct={disk} color="bg-teal-500" total={shortCapacity(v.rootTotal)}/>
    </span>
    <span className="flex flex-wrap items-center justify-between gap-2 text-xs">
      <span className="inline-flex items-center gap-1"><ArrowDown size={14} className="text-cyan-500"/>入站 {rate(v.rxBps,true)}</span>
      <span className="inline-flex items-center gap-1"><ArrowUp size={14} className="text-teal-500"/>出站 {rate(v.txBps,true)}</span>
    </span>
    {!!findings.length&&<span className="text-xs text-amber-600">{fresh?"":"上次快照 · "}主机安全线索 {findings.length} 项</span>}
    <HostTagList tags={item.tags} compact/>
    <span className="mt-auto flex flex-wrap items-center justify-between gap-2 border-t border-slate-200 pt-3 dark:border-slate-800">
      <span className={muted}>快照 {time}</span>
      <span className="inline-flex items-center gap-1 text-cyan-700 dark:text-cyan-300"><HardDrive size={14}/>查看主机详情<ChevronRight size={15} /></span>
    </span>
  </button>;
  return <section className="space-y-4 break-words">
    <div className="flex flex-wrap items-center gap-3">
      <h2 className="flex min-w-0 items-start gap-2 text-lg font-semibold [overflow-wrap:anywhere]">
        <Server size={19} className="mt-1 shrink-0"/>{name}
      </h2>{badge}
      <span className={muted}>{source} · 快照接收时间 {time}（北京时间）</span>
    </div>
    <SystemInfo host={host}/>
    {logs&&<section className={panel+" space-y-2 text-sm"}>
      <h3 className="font-medium">服务日志 · {fresh?"近 5 分钟":"快照已过期 · 采样前 5 分钟"}</h3>
      {logs.nginx!==undefined && (logs.nginx?<p>Nginx · 上游超时 {logs.nginx.nginxTimeout} · 连接失败 {logs.nginx.nginxRefused} · 响应异常 {logs.nginx.nginxBroken}</p>
        :<p className="text-amber-600">未读到 Nginx 错误日志，请核对路径和权限。</p>)}
      {logs.docker!==undefined && (logs.docker?<p>Docker · 已读 {logs.read}/{logs.total} 个运行中容器 · 程序异常 {logs.docker.dockerCrash} · 内存不足 {logs.docker.dockerMemory} · 数据库连接异常 {logs.docker.dockerDB}</p>
        :<p className="text-amber-600">Docker 等待采样或本机接口不可用。</p>)}
      {logs.docker && logs.read!==logs.total && <p className="text-amber-600">部分容器未采集，计数仅覆盖已读日志。</p>}
      {!!logs.containers?.length && <p className={muted}>命中容器（最多 8 个） · {logs.containers.join("、")}</p>}
      {evidence&&<ArchivedLogs key={"archive-"+id} agentId={id.slice(6)} archive="service"/>}
      {evidence&&<LogEvidence key={id} agentId={id.slice(6)} metrics={Object.keys({...logs.nginx,...logs.docker})}/>}
    </section>}
    {win&&inv&&<section className={panel+" space-y-3 text-sm"}>
      <h3 className="font-medium">Windows 进程与 TCP 连接 · {fresh?"当前快照":"上次快照"}</h3>
      <p>{inv.tcpReadable?`IPv4 监听 ${inv.listening} · 已建立 ${inv.established}`:"TCP 表不可读"}{inv.partial?" · 进程采样不完整":""}</p>
      <p>远程桌面配置 · {inv.rdp===undefined?"未知":inv.rdp?"允许":"禁用"}　SMBv1 显式配置 · {inv.smb1===undefined?"未核实":inv.smb1?"启用":"禁用"}　Defender 实时保护 · {item.softwareAudit?.defenderRealtime===undefined?"未知":item.softwareAudit.defenderRealtime?"启用":"关闭"}</p>
      {inv.startupChanged!==undefined&&<p className={inv.startupChanged?"text-amber-600":muted}>系统启动项 · {inv.startupChanged?"与上次采样相比有变更，请复核":"与上次采样一致"}</p>}
      {!!item.softwareAudit?.windowsKB?.length&&<details><summary className="cursor-pointer">已安装 KB（WMI 可见，最多 128 项）</summary><p className="break-all">{item.softwareAudit.windowsKB.join(" · ")}</p></details>}
      <details><summary className="cursor-pointer">进程工作集前 12 名</summary>
        {inv.top?.map(p=><p key={p.pid} className="mt-2 break-all">{p.name} · PID {p.pid} · CPU {value(p.cpu,"%")} · 内存 {p.rss?shortCapacity(p.rss):"—"}</p>)}
      </details>
      {!!inv.sockets?.length&&<details><summary className="cursor-pointer">监听与连接明细（各最多 64 条）</summary>
        <div className="max-h-64 overflow-auto">{inv.sockets.map((s,i)=><p className="mt-2 break-all" key={i}>{s.name} · PID {s.pid} · {s.local} {s.remote?"→ "+s.remote:"监听"}</p>)}</div>
      </details>}
      <p className={muted}>补丁核验 · {item.softwareAudit?.osUpdateSource==="windows-update-cache"?"本机 Windows Update 缓存":item.softwareAudit?.osUpdateSource==="windows-update-partial"?"本机缓存仅部分可读":"尚未取得本机更新缓存"}。离线缓存可能过期，请核对 WSUS 或 Windows Update。</p>
    </section>}
    {win&&<section className={panel+" space-y-3 text-sm"}>
      <h3 className="font-medium">Windows 事件日志 · {fresh?"近 5 分钟":"上次快照前 5 分钟"}</h3>
      {!channels?<p className={muted}>未启用或暂无采样。请核对本机授权和节点采集设置。</p>:
        <div className="grid gap-4 lg:grid-cols-3">
          {(["failedLogons","systemErrors","applicationErrors","rdpAuth","accountChanges","groupChanges","tasks","services","defender","powershell","auditCleared"] as const).map(k=>{
            const entry=channels[k];
            if(entry===undefined)return null;
            return <div key={k} className="space-y-2">
              <p>{{failedLogons:"安全 · 登录失败 (4625)",systemErrors:"系统 · 严重和错误",applicationErrors:"应用 · 严重和错误",rdpAuth:"RDP 认证事件 (1149)",accountChanges:"账号变更",groupChanges:"安全组新增成员",tasks:"计划任务新增或修改",services:"服务安装",defender:"Defender 检测或保护异常",powershell:"PowerShell 严重和错误",auditCleared:"安全日志清除"}[k]}</p>
              <strong className={entry?.count===0?"":"text-amber-600"}>{entry?(entry.count===256?"≥ 256":entry.count)+" 次":"不可读，请检查权限"}</strong>
              {entry?.recent?.map((e,i)=><p className={muted+" break-all"} key={i}>{new Date(e.at).toLocaleString("zh-CN",{timeZone:"Asia/Shanghai"})} · {e.provider} · ID {e.id}</p>)}
            </div>;
          })}
        </div>}
      <p className={muted}>每个通道最多显示最近 3 条事件摘要，时间为北京时间。只统计系统已记录的事件。</p>
    </section>}
    {!win&&!security&&<p className={muted}>主机入侵检测 · {id.startsWith("agent-")?"未启用或暂无采样":"SSH 资源采集未覆盖"}</p>}
    {security&&<section className={panel+" space-y-2 text-sm"}>
      <h3 className="flex flex-wrap items-center gap-2 font-medium">主机入侵检测
        <span className={!fresh||missing.length||findings.length?"text-amber-600 dark:text-amber-400":muted}>
          {fresh?securityStatus:"快照已过期 · 当前状态未知"}
        </span>
        <span className={muted}>{fresh?"":"上次快照 · "}已采集 {coverage}/{securityKeys.length} 项</span>
      </h3>
      {!!missing.length&&<p className="text-xs text-amber-600 dark:text-amber-400">未采集 {missing.length} 项 · {missing.map(k=>securityLabels[k]).join("、")}。请核对采集权限和数据来源。</p>}
      {findings.map(k=><p key={k} className="text-amber-700 dark:text-amber-400">{securityDetail(k,security[k]!)}</p>)}
      <p className={muted}>{fresh?"近":"采样前"} 5 分钟 SSH 认证失败 {security.sshFailures===undefined?"未采集":value(security.sshFailures)+" 次"}（累计 {securityLimit("sshFailures")} 次触发） · 临时目录程序 {security.tempPid===undefined?"未采集":security.tempPid?"有记录":"未发现"} · 近 10 分钟关键文件监测 {securityKeys.filter(k=>k in fileLabels && security[k]!==undefined).length} / {Object.keys(fileLabels).length}</p>
      <p className={muted}>系统日志 · {security.logSource?logSources[security.logSource]:"未上报"} · 近 5 分钟
        {securityKeys.filter(k=>k in logLabels && security[k]!==undefined).map(k=><span key={k}> · {securityLabels[k]} {security[k]} 次</span>)}
      </p>
      <HostReview key={"review-"+id} agent={id.slice(6)}/>
      {evidence&&<ArchivedLogs key={"archive-"+id} agentId={id.slice(6)} archive="security"/>}
      {evidence&&<LogEvidence key={id} agentId={id.slice(6)}
        metrics={["sshFailures",...Object.keys(logLabels)].filter(k=>k in security)}/>}
      <p className={muted}>按心跳抽样，可能漏掉短时进程。文件以本次启用或重启后的首次读取为基准。正常运维也可能触发提醒。</p>
    </section>}
    <div className="grid gap-4 md:grid-cols-3">
      <Meter icon={Cpu} title="CPU 使用率" pct={v.cpuPct} detail={value(v.cores, " 个逻辑核") + (win?"":" · 不含 I/O 等待")} />
      <Meter icon={MemoryStick} title="内存使用率" pct={memory} detail={capacity(v.memAvailable) + " 可用 / 共 " + capacity(v.memTotal)} />
      <Meter icon={HardDrive} title={win?"系统盘使用率 · "+host.disk:"根文件系统使用率 · /"} pct={disk} detail={capacity(v.rootAvailable) + " 可用 / 共 " + capacity(v.rootTotal)} />
    </div>
    <StorageDetail host={host}/>
    <div className={win?"grid gap-4 md:grid-cols-2":"grid gap-4 md:grid-cols-3"}>
      {win?<Readings title="主机进程" rows={[["进程总数",value(v.processes)]]}/>:<><Readings title="系统负载" rows={[["1 分钟", value(v.load1)], ["5 分钟", value(v.load5)], ["15 分钟", value(v.load15)]]} />
      <Readings title={"磁盘读写 · " + (host.disk || "未指定")} rows={[["读取", rate(v.readBps)], ["写入", rate(v.writeBps)]]} /></>}
      <Readings title={"网卡收发 · " + (host.interface || "未指定")} rows={[["入站", rate(v.rxBps, true)], ["出站", rate(v.txBps, true)]]} />
    </div>
    {!win&&<Readings title="整机 TCP" rows={[["当前连接（含 CLOSE_WAIT）", value(v.tcp)], ["重传速率", value(v.retransPerSec, " 段/秒")]]} />}
    <p className={muted}>{v.intervalSec ? "CPU 使用率和各项速率取最近 " + value(v.intervalSec, " 秒的平均值。") : "等待两次连续采样后计算 CPU 使用率和速率。"}网卡统计包含该接口上的所有流量。</p>
  </section>;
}
