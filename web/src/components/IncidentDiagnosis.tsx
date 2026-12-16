"use client";

import { ArrowRight, ClipboardList } from "lucide-react";
import type { IncidentDetail } from "@/lib/incidents";
import { formatDateTime } from "@/lib/ui-types";
import { rate } from "./HostMetrics";

const muted="text-xs leading-5 text-slate-500 dark:text-slate-400";
const panel="rounded-xl border border-slate-200 bg-white p-4 sm:p-5 dark:border-slate-800 dark:bg-slate-900";
const number=(n?:number|null)=>n==null?"—":n.toLocaleString("zh-CN",{maximumFractionDigits:2});
const pct=(n:number,total:number)=>total?(n*100/total).toFixed(2)+"%":"—";
const bandwidth=(n:number|null)=>rate(n??undefined,true);
const stamp=(n:number)=>formatDateTime(new Date(n).toISOString());

export function IncidentDiagnosis({data:d}:{data:IncidentDetail["diagnosis"]}) {
  const {current,before}=d;
  const metrics=[
    ["请求次数",number(before?.requests),number(current?.requests)],
    ["5xx 占比",before?pct(before.failures,before.known):"—",current?pct(current.failures,current.known):"—"],
    ["响应字节",number(before?.bytes),number(current?.bytes)],
    ["高敏命中",number(before?.sensitive),number(current?.sensitive)],
  ];
  return <section className={panel+" space-y-4"}>
    <div className="flex flex-wrap items-center justify-between gap-2">
      <h3 className="inline-flex items-center gap-2 font-semibold"><ClipboardList size={17}/>排查建议</h3>
      <span className={muted}>截至 {stamp(d.at)} · 前 5 分钟与当前 5 分钟对比</span>
    </div>
    <ol className="list-decimal space-y-1 rounded-lg bg-cyan-500/5 py-3 pl-8 pr-3 leading-6 marker:text-cyan-600 dark:marker:text-cyan-300">
      {d.tips.map(t=><li className="break-words" key={t}>{t}</li>)}
    </ol>
    <dl className="grid grid-cols-2 gap-3 xl:grid-cols-4">
      {metrics.map(([label,a,b])=><div key={label}>
        <dt className={muted}>{label}</dt>
        <dd className="mt-1 flex flex-wrap items-center gap-2"><span className={muted}>{a}</span><ArrowRight size={13}/><b>{b}</b></dd>
      </div>)}
    </dl>
    <h4 className="font-medium">主机与网络</h4>
    {!d.network.length && <p className={muted}>未关联网络监控，链路状态未知。</p>}
    <div className="grid gap-3 xl:grid-cols-2">
      {d.network.map((r,i)=><div key={i} className="space-y-1.5 rounded-lg border border-slate-200 p-3 dark:border-slate-800">
        <div className="flex flex-wrap items-center justify-between gap-1">
          <strong className="break-all">{r.name} <span className={muted}>{r.type}</span></strong>
          <span className={["流量上升","检查异常","波动"].includes(r.state)?"text-amber-700 dark:text-amber-300":muted}>{r.state}</span>
        </div>
        <div className="flex flex-wrap gap-x-4 gap-y-1 text-xs">
          <span>入站 {bandwidth(r.beforeRx)} → {bandwidth(r.rx)}</span>
          <span>出站 {bandwidth(r.beforeTx)} → {bandwidth(r.tx)}</span>
        </div>
        <p className={muted}>当前 {r.samples} 个样本
          {["探针","SSH"].includes(r.type)?` · 峰值 CPU ${number(r.cpu)}% · 内存 ${number(r.memory)}% · TCP 重传 ${number(r.retrans)} 段/秒`:
            r.samples?` · 检查失败 ${r.losses} 次`:""}
        </p>
      </div>)}
    </div>
    <div className="grid gap-4 sm:grid-cols-2">
      <div className="space-y-2">
        <h4 className="font-medium">被调版本对比</h4>
        <p className={muted}>近 30 分钟 {d.changes.length} 条变更 · 调用汇总自 {stamp(d.since)}</p>
        {!d.versions.length && <p className={muted}>没有版本调用样本</p>}
        {d.versions.map(v=><div key={JSON.stringify([v.source,v.callerId,v.version])} className="flex flex-wrap justify-between gap-1">
          <div className="min-w-0 break-all">{v.caller} · <code>{v.version||"版本未知"}</code><p className={muted}>{v.source}</p></div>
          <span>5xx {v.failures} / {v.requests} · {pct(v.failures,v.requests)}</span>
        </div>)}
      </div>
      <div className="space-y-2">
        <h4 className="font-medium">同期调用路径</h4>
        {!d.paths.length && <p className={muted}>没有调用样本</p>}
        {d.paths.map((v,i)=><div key={i} className="flex flex-wrap justify-between gap-1">
          <span className="break-all">{[v.caller,...v.hops,v.receiver].join(" → ")}</span><span>5xx {v.failures} / {v.requests} · {pct(v.failures,v.requests)}</span>
        </div>)}
      </div>
    </div>
    <p className={muted}>请求与主机按当前业务归属回看。网卡包含其他业务流量。调用汇总独立上报，覆盖范围可能与 API 采样不同。缺失读数显示“—”。</p>
  </section>;
}
