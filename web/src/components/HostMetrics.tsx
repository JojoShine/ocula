"use client";

import type { Devices } from "@/lib/ssh-device";
import { ArrowDown, ArrowUp, ChevronRight, Cpu, HardDrive, MemoryStick, Server, type LucideIcon } from "lucide-react";
import type { AgentNodeDTO, PaginationMeta } from "@/lib/ui-types";
import { hostSnapshot, usage } from "@/lib/host-metrics";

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

export type HostPage = Devices & {
  agents: Pick<AgentNodeDTO, "id" | "name" | "status" | "version" | "online" | "hostFresh" | "statsJson">[];
  sshCount: number;
  pagination: PaginationMeta;
};

export function monitoredHosts(data: HostPage) {
  return [
    ...data.devices.map(d => ({
      device:d, id:"ssh-"+d.id, name:d.name, source:"SSH · " + d.host, received:Date.parse(d.sampledAt),
      host:d.snapshot, fresh:d.fresh, status:d.lastError?(d.paused?"连接异常 · 已暂停":"连接异常 · 上次快照"):d.paused?"监控已暂停":d.fresh?"SSH 采集正常":"快照已过期",
    })),
    ...data.agents.flatMap(agent => {
      const host = hostSnapshot(agent.statsJson);
      const fresh = agent.online && agent.hostFresh;
      return host && agent.status === "active" ? [{
        device:undefined, id:"agent-"+agent.id, name:agent.name, source:"探针 v"+agent.version, received:agent.statsJson?.hostReceivedAt,
        host, fresh, status:fresh?"探针在线":agent.online?"主机指标已过期":"心跳超时 · 上次快照",
      }] : [];
    }),
  ];
}

type Item = ReturnType<typeof monitoredHosts>[number];

export function HostMetrics({ item, onSelect }: { item: Item; onSelect?: () => void }) {
  const {id, name, source, status, received, host, fresh} = item;
  const v = host.values;
  const memUsed = v.memTotal !== undefined && v.memAvailable !== undefined ? v.memTotal - v.memAvailable : undefined;
  const memory = usage(memUsed, v.memTotal);
  const disk = usage(v.rootUsed, v.rootTotal);
  const mounts = host.mounts ?? [];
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
        <span className="shrink-0">TCP {value(v.tcp)}</span>
      </span>
    </span>
    <span className="mt-auto grid grid-cols-3 gap-2 2xl:gap-3">
      <SummaryMeter title="CPU" pct={v.cpuPct} color="bg-cyan-500" total={value(v.cores, " 核")}/>
      <SummaryMeter title="内存" pct={memory} color="bg-indigo-400" total={shortCapacity(v.memTotal)}/>
      <SummaryMeter title="根分区" pct={disk} color="bg-teal-500" total={shortCapacity(v.rootTotal)}/>
    </span>
    {mounts.length > 0 && <span className="grid gap-1 text-xs">
      {mounts.slice(0, 2).map(m=><span key={m.path} className="flex items-start gap-2">
        <HardDrive size={14} className="shrink-0 text-slate-500"/>
        <span className="min-w-0 flex-1 [overflow-wrap:anywhere]">{m.path}</span>
        <span className="shrink-0">{shortCapacity(m.total)}</span>
      </span>)}
      {mounts.length > 2 && <span className={muted}>另有 {mounts.length - 2} 个挂载点，点开查看</span>}
    </span>}
    <span className="flex flex-wrap items-center justify-between gap-2 text-xs">
      <span className="inline-flex items-center gap-1"><ArrowDown size={14} className="text-cyan-500"/>入站 {rate(v.rxBps,true)}</span>
      <span className="inline-flex items-center gap-1"><ArrowUp size={14} className="text-teal-500"/>出站 {rate(v.txBps,true)}</span>
    </span>
    <span className="flex flex-wrap items-center justify-between gap-2 border-t border-slate-200 pt-3 dark:border-slate-800">
      <span className={muted}>快照 {time}</span>
      <span className="inline-flex items-center gap-1 text-cyan-700 dark:text-cyan-300">查看详情<ChevronRight size={15} /></span>
    </span>
  </button>;
  return <section className="space-y-4 break-words">
    <div className="flex flex-wrap items-center gap-3">
      <h2 className="flex min-w-0 items-start gap-2 text-lg font-semibold [overflow-wrap:anywhere]">
        <Server size={19} className="mt-1 shrink-0"/>{name}
      </h2>{badge}
      <span className={muted}>{source} · 快照接收时间 {time}（北京时间）</span>
    </div>
    <div className="grid gap-4 md:grid-cols-3">
      <Meter icon={Cpu} title="CPU 使用率" pct={v.cpuPct} detail={value(v.cores, " 个逻辑核") + " · 不含 I/O 等待"} />
      <Meter icon={MemoryStick} title="内存使用率" pct={memory} detail={capacity(v.memAvailable) + " 可用 / 共 " + capacity(v.memTotal)} />
      <Meter icon={HardDrive} title="根分区使用率 · /" pct={disk} detail={capacity(v.rootAvailable) + " 可用 / 共 " + capacity(v.rootTotal)} />
      <Readings title="系统负载" rows={[["1 分钟", value(v.load1)], ["5 分钟", value(v.load5)], ["15 分钟", value(v.load15)]]} />
      <Readings title={"磁盘读写 · " + (host.disk || "未指定")} rows={[["读取", rate(v.readBps)], ["写入", rate(v.writeBps)]]} />
      <Readings title={"网卡收发 · " + (host.interface || "未指定")} rows={[["入站", rate(v.rxBps, true)], ["出站", rate(v.txBps, true)]]} />
    </div>
    {mounts.length > 0 && <Readings title="其他本地挂载点 · 总容量" rows={mounts.map(m=>[m.path,capacity(m.total)])}/>}
    <Readings title="整机 TCP" rows={[["当前连接（含 CLOSE_WAIT）", value(v.tcp)], ["重传速率", value(v.retransPerSec, " 段/秒")]]} />
    <p className={muted}>{v.intervalSec ? "CPU 使用率和各项速率取最近 " + value(v.intervalSec, " 秒的平均值。") : "等待两次连续采样后计算 CPU 使用率和速率。"}网卡统计包含该接口上的所有流量。</p>
  </section>;
}
