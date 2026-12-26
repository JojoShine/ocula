"use client";

import { ArchivedLogs } from "./LogEvidence";
import { AlertMailSettings } from "./AlertMailSettings";
import { useReadOnly } from "@/lib/read-only";

import { useEffect, useState, useRef } from "react";
import { Activity, ArrowUpRight, BellRing, RefreshCw, Server, ShieldAlert, SlidersHorizontal } from "lucide-react";
import { Input } from "./ui/Input";
import { DataTable } from "./ui/DataTable";
import { Pagination } from "./ui/Pagination";
import { apiFetch, formatDateTime, type Severity } from "@/lib/ui-types";
import { labels, resources, type Limits } from "@/lib/host-history";

const statuses = {active:"进行中",unlinked:"未关联事件",pending:"待确认",confirmed:"已确认",resolved:"已恢复"};
const levels = {critical:"严重",high:"高危",medium:"中危",low:"低危"};
type Row = {
  archive?:"service"|"security"; id:string; deviceId?:string; monitorId?:string; title:string; name:string; severity:Severity; status:keyof typeof statuses;
  openedAt?:string; lastSeenAt:string; ackBy?:string; ackAt?:string; resolvedAt?:string;
};
type Result = {rows:Row[]; total:number; page:number; hostCount:number; serviceCount:number; apiCount:number; limits:Limits};
const muted = "text-xs text-slate-500 dark:text-slate-400";
const panel = "rounded-xl border bg-white dark:bg-slate-900 ";
const border = "border-slate-200 dark:border-slate-800";
const button = "inline-flex items-center gap-1.5 rounded-lg border border-slate-300 px-3 py-2 text-sm hover:border-cyan-500 disabled:opacity-50 dark:border-slate-700";

export function AlertsTab({onDevice,onFact,onOpenFacts,onService,unlinked}:{unlinked?:boolean;onService:(id:string)=>void;onDevice:(id:string)=>void;onFact:(id:string)=>void;onOpenFacts?:()=>void}) {
  const readOnly = useReadOnly();
  const dialog=useRef<HTMLDialogElement>(null);
  const [evidence,openEvidence]=useState<Row>();
  const [source,choose] = useState("all");
  const [status,filter] = useState(unlinked?"unlinked":"active");
  const [page,turn] = useState(1);
  const [size,resize] = useState(10);
  const [revision,refresh] = useState(0);
  const [data,setData] = useState<Result>();
  const [busy,setBusy] = useState(false);
  const [editing,edit] = useState(false);
  const [error,setError] = useState("");
  const [notice,notify] = useState("");
  useEffect(()=>{
    const c = new AbortController();
    const load = async () => {
      try {
        const result = await apiFetch<Result>("/api/v1/alerts?source="+source+"&status="+status+"&page="+page+"&pageSize="+size,{signal:c.signal});
        if (!c.signal.aborted) { setData(result); turn(result.page); setError(""); }
      } catch { if(!c.signal.aborted) setError("告警更新失败，请刷新。"); }
    };
    void load();
    const timer = setInterval(load,30000);
    return ()=>{c.abort();clearInterval(timer);};
  },[source,status,page,size,revision]);

  async function submit(body:object,message:string) {
    setBusy(true); notify("");
    try {
      await apiFetch("/api/v1/alerts",{method:"POST",body:JSON.stringify(body)});
      edit(false); notify(message); refresh(n=>n+1);
    } catch(e) { notify(e instanceof Error ? e.message : "提交失败，请重试。"); }
    finally { setBusy(false); }
  }
  const counts = [
    ["all","全部运行告警",data && data.hostCount+data.serviceCount,BellRing],
    ["host","主机告警",data?.hostCount,Server],
    ["service","服务监控",data?.serviceCount,Activity],
  ] as const;
  return <section className="min-w-0 space-y-4 text-sm tabular-nums">
    <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 sm:gap-4">
      {counts.map(([id,label,count,Icon])=>
        <button key={id} aria-pressed={source===id} onClick={()=>{choose(id);turn(1);if(status!=="unlinked")filter("active");}}
          className={panel+" p-3 text-left sm:p-4 "+(source===id?"border-cyan-500 ring-1 ring-inset ring-cyan-500":border+" hover:border-cyan-500")}>
          <span className={muted+" flex items-center gap-2"}><Icon size={16} className="hidden text-cyan-600 dark:text-cyan-400 sm:block"/>{label}</span>
          <strong className="mt-2 block text-2xl">{count??"—"}</strong>
        </button>)}
      <button type="button" onClick={()=>onOpenFacts?onOpenFacts():undefined}
        className={panel+border+" p-3 text-left sm:p-4 hover:border-cyan-500"}>
        <span className={muted+" flex items-center justify-between gap-2"}>
          <span className="flex items-center gap-2"><ShieldAlert size={16} className="hidden text-amber-600 dark:text-amber-400 sm:block"/>待研判 API 风险</span>
          <span className="inline-flex items-center gap-0.5 text-cyan-700 dark:text-cyan-300">风险研判<ArrowUpRight size={13}/></span>
        </span>
        <strong className="mt-2 block text-2xl">{data?.apiCount??"—"}</strong>
      </button>
    </div>
    <div className="flex flex-wrap items-center justify-between gap-2">
      <div className="flex flex-wrap items-center gap-1">{Object.entries(statuses).map(([id,name])=>
        <button key={id} aria-pressed={status===id} onClick={()=>{filter(id);turn(1);}}
          className={"rounded-lg px-2.5 py-2 text-xs "+(status===id?"bg-cyan-700 text-white":"hover:bg-slate-400/10")}>{name}</button>)}</div>
      <div className="flex flex-wrap gap-2">
        {!readOnly && <AlertMailSettings className={button}/>}
        {!readOnly && <button className={button} aria-expanded={editing} onClick={()=>{edit(!editing);notify("");}}><SlidersHorizontal size={15}/>主机阈值</button>}
        <button className={button} aria-label="刷新告警" onClick={()=>refresh(n=>n+1)}><RefreshCw size={15}/></button>
      </div>
    </div>
    {editing && data && <form className={panel+border+" space-y-3 p-4"} onSubmit={e=>{
      e.preventDefault();
      const form = new FormData(e.currentTarget);
      void submit({action:"limits",...Object.fromEntries(resources.map(k=>[k,Number(form.get(k))]))},"阈值已保存，从下次采样开始生效。");
    }}>
      <p>全部主机 · 使用率阈值</p>
      <div className="flex flex-wrap items-center gap-4">
        {resources.map(k=><label key={k} className="inline-flex items-center gap-1 whitespace-nowrap">{labels[k]} <Input className="max-w-20 shrink-0" type="number" name={k}
          defaultValue={data.limits[k]} min={1} max={100} required/> %</label>)}
        <button className="rounded-lg bg-cyan-700 px-3 py-2 text-white" disabled={busy}>保存阈值</button>
      </div>
      <p className={muted}>连续 3 次达到阈值触发，连续 2 次低于阈值恢复。超过 120 秒没有采样会单独告警，收到新采样后恢复。</p>
    </form>}
    {notice && <p role="status">{notice}</p>}
    {error && <p role="alert" className="text-rose-500">{error}</p>}
    {data ? <div className={panel+border+" min-w-0 p-3"}>
      <div className={muted+" mb-3"}>仅展示主机资源、采集断连与服务监控运行态告警（每 30 秒刷新）；API 安全风险统一在「安全分析 → 风险研判」研判处置</div>
      <DataTable pagination={{page:data.page,pageSize:size,total:data.total}} label="告警列表" header={<><th>级别</th><th>告警与来源</th><th>状态</th><th>时间</th><th className="text-right">操作</th></>}>
        {!data.rows.length && <tr><td colSpan={5} className="text-center"><p className={muted+" py-8"}>当前筛选下暂无告警</p></td></tr>}
        {data.rows.map(r=><tr key={(r.deviceId||r.monitorId?"monitor":"api")+r.id}>
          <td className={"whitespace-nowrap font-medium "+(r.severity==="critical"?"text-rose-500":r.severity==="high"?"text-amber-600 dark:text-amber-400":"")}>{levels[r.severity]??r.severity}</td>
          <td className="min-w-48 break-all"><div className="font-medium">{r.title}</div>
            <div className={muted+" mt-1"}>{r.deviceId?"主机":r.monitorId?"服务":"API"} · {r.name}</div></td>
          <td className="whitespace-nowrap"><span className={r.status==="pending"?"text-amber-600 dark:text-amber-400":r.status==="confirmed"?"text-cyan-700 dark:text-cyan-300":"text-emerald-600 dark:text-emerald-400"}>
            {r.status==="resolved"?(r.deviceId||r.monitorId?"已恢复":"已修复"):statuses[r.status]}</span>
            {r.ackBy && <div className={muted}>{r.ackBy} · {formatDateTime(r.ackAt)}</div>}</td>
          <td className={muted+" whitespace-nowrap"}>{r.openedAt && <div>触发 {formatDateTime(r.openedAt)}</div>}
            {r.resolvedAt ? "恢复 "+formatDateTime(r.resolvedAt) : r.openedAt!==r.lastSeenAt && "最近 "+formatDateTime(r.lastSeenAt)}</td>
          <td><div className="flex flex-wrap justify-end gap-2 whitespace-nowrap">
            {!readOnly && (r.deviceId||r.monitorId) && r.status==="pending" && <button className={button} disabled={busy}
              onClick={()=>void submit({action:"ack",id:r.id},"告警已确认，恢复后将自动归档。")}>确认告警</button>}
            {!readOnly&&r.archive&&<button className="text-cyan-700 dark:text-cyan-300" onClick={()=>{openEvidence(r);dialog.current?.showModal();}}>告警日志</button>}
            <button className="text-cyan-700 dark:text-cyan-300" onClick={()=>r.deviceId?onDevice(r.deviceId):r.monitorId?onService(r.monitorId):onFact(r.id)}>{r.deviceId?"查看主机":r.monitorId?"查看监控":"查看风险"}</button>
          </div></td>
        </tr>)}
      </DataTable>
      <Pagination label="告警分页" total={data.total} page={data.page} pageSize={size} onPageChange={turn} onPageSizeChange={n=>{resize(n);turn(1);}}/>
    </div> : !error && <p>读取告警中…</p>}
    <dialog ref={dialog} aria-label="告警日志" onClose={()=>openEvidence(undefined)}
      className="m-auto max-h-[85dvh] w-[min(56rem,95vw)] space-y-3 rounded-xl bg-white p-5 text-sm text-slate-900 backdrop:bg-black/60 dark:bg-slate-900 dark:text-slate-100">
      <div className="flex items-center justify-between gap-3">
        <h3 className="font-semibold">{evidence?.name} · {evidence?.title}</h3>
        <button className={button} onClick={()=>dialog.current?.close()}>关闭</button>
      </div>
      {evidence?.archive&&evidence.deviceId&&<ArchivedLogs key={evidence.id} agentId={evidence.deviceId.slice(6)} archive={evidence.archive} alertId={evidence.id}/>}
    </dialog>
  </section>;
}
