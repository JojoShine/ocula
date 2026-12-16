"use client";

import { useEffect, useState, type FormEvent } from "react";
import type { Business, Inventory } from "@/lib/business";
import { changeKinds } from "@/lib/diagnosis";
import { apiFetch, formatDateTime } from "@/lib/ui-types";
import { Input } from "./ui/Input";
import { Select } from "./ui/Select";

type History = {
  changes:{id:string;kind:keyof typeof changeKinds;version:string;summary:string;at:string;source:string}[];
  calls:{id:string;callerId:string;requests:number;failures:number;version:string;at:string;source:string}[];
};
const muted="text-xs text-slate-500 dark:text-slate-400";
const button="rounded-lg border border-slate-300 px-3 py-2 hover:border-cyan-500 disabled:opacity-50 dark:border-slate-700";
const url="/api/v1/operations";
function localMinute() {
  const now=new Date();
  return new Date(+now-now.getTimezoneOffset()*60000).toISOString().slice(0,16);
}

export function BusinessOperations({item,data}:{item:Business;data:Inventory}) {
  const [history,setHistory]=useState<History>();
  const [revision,refresh]=useState(0);
  const [form,setForm]=useState("");
  const [kind,choose]=useState("release");
  const [caller,setCaller]=useState("");
  const [hops,setHops]=useState<string[]>([]);
  const [error,warn]=useState("");
  const [loadingError,setLoadingError]=useState(false);
  const [busy,setBusy]=useState(false);
  const other=data.systems.filter(b=>b.id!==item.id);
  const source=other.find(s=>s.id===caller)??other[0];
  const call=form==="call";
  const options=data.resources.filter(r=>["TCP","ICMP","SNMPv2c","SNMPv3"].includes(r.type) &&
    (item.resources.includes(r.key)||source?.resources.includes(r.key)));
  const label=(id:string)=>options.find(r=>r.key===id)?.name??"监控已移除";
  useEffect(()=>{
    const c=new AbortController();
    const load=()=>apiFetch<History>(url+"?businessId="+encodeURIComponent(item.id),{signal:c.signal})
      .then(result=>{if (!c.signal.aborted) {setHistory(result);setLoadingError(false);}})
      .catch(()=>{if (!c.signal.aborted) setLoadingError(true);});
    void load();
    const timer=setInterval(load,60000);
    return ()=>{c.abort();clearInterval(timer);};
  },[item.id,revision]);
  function show(next:string) {
    setForm(next);setHops([]);warn("");
  }
  async function save(e:FormEvent<HTMLFormElement>) {
    e.preventDefault();
    if (busy) return;
    const values=new FormData(e.currentTarget);
    const at=new Date(String(values.get("at")));
    if (!Number.isFinite(+at)) return warn("请填写有效时间");
    const common={businessId:item.id,at:at.toISOString(),version:values.get("version")};
    const payload=call?{...common,kind:"call",callerId:source?.id,requests:Number(values.get("requests")),
      failures:Number(values.get("failures")),monitorIds:hops.map(k=>k.slice("monitor:".length))}:
      {...common,kind,summary:values.get("summary")};
    setBusy(true);warn("");
    try {
      await apiFetch(url,{method:"POST",body:JSON.stringify(payload)});
      show("");refresh(n=>n+1);
    } catch(e) {warn(e instanceof Error?e.message:"保存失败");}
    finally {setBusy(false);}
  }
  return <section className="space-y-3 rounded-xl border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-slate-900">
    <div className="flex flex-wrap items-center justify-between gap-2">
      <h3 className="font-semibold">发布变更与调用记录</h3>
      <div className="flex flex-wrap gap-2">
        <button className={button} disabled={busy} onClick={()=>show("change")}>记录变更</button>
        <button className={button} disabled={busy||!source} onClick={()=>show("call")}>记录调用</button>
      </div>
    </div>
    <p className={muted+" break-all"}>业务 ID · {item.id}　{source?"只记录已发生的变更和实测调用，请勿填写凭据或个人信息。":"需要至少两个业务才能记录调用。"}</p>
    {form && <form key={form} onSubmit={save} className="space-y-3 border-y border-slate-200 py-4 dark:border-slate-800">
      <div className="grid gap-3 md:grid-cols-3">
        {call?<div>调用方<Select className="mt-1 w-full" ariaLabel="调用方" value={source?.id??""}
          onChange={id=>{setCaller(id);setHops([]);}} options={other.map(b=>({value:b.id,label:b.name}))}/></div>:
          <div>变更类型<Select className="mt-1 w-full" ariaLabel="变更类型" value={kind} onChange={choose}
            options={Object.entries(changeKinds).map(([value,label])=>({value,label}))}/></div>}
        <label>{call?"汇总截止分钟":"变更时间"}<Input className="mt-1" type="datetime-local" name="at" required defaultValue={localMinute()} max={localMinute()}/></label>
        <label>{call?"被调版本（可选）":"版本或变更编号"}<Input name="version" className="mt-1" required={!call} maxLength={80} placeholder="v1.2.0"/></label>
      </div>
      {call?<div className="space-y-3">
        <p className={muted}>填写截至所选时间的 1 分钟汇总，调用方向为 {source?.name} → {item.name}。同一分钟、相同调用方和版本只记录一次。</p>
        <div className="grid gap-3 sm:grid-cols-2">
          <label>调用次数<Input className="mt-1" name="requests" type="number" min={1} max={100000000} required/></label>
          <label>5xx 次数<Input className="mt-1" name="failures" type="number" min={0} defaultValue={0} required/></label>
        </div>
        {!!options.length && <div className="flex flex-wrap items-center gap-2">
          <Select className="w-56" value="" ariaLabel="添加路径节点" placeholder="按顺序添加网络节点" onChange={id=>setHops([...hops,id])}
            options={options.filter(r=>!hops.includes(r.key)).map(r=>({value:r.key,label:r.name}))}/>
          {hops.map((h,i)=><button key={h} className={button} type="button" onClick={()=>setHops(hops.filter(k=>k!==h))}>{i+1}. {label(h)} ×</button>)}
        </div>}
      </div>:<label className="block">变更摘要<Input name="summary" className="mt-1" maxLength={200}/></label>}
      {error && <p className="text-rose-500" role="alert">{error}</p>}
      <div className="flex gap-2"><button className="rounded-lg bg-cyan-700 px-3 py-2 text-white" disabled={busy}>保存记录</button>
        <button type="button" disabled={busy} className={button} onClick={()=>show("")}>取消</button></div>
    </form>}
    {loadingError && <p role="alert">记录读取失败，请刷新重试。</p>}
    {history && <div className="grid gap-4 sm:grid-cols-2">
      <div className="max-h-48 space-y-2 overflow-auto"><h4 className={muted}>最近变更</h4>
        {!history.changes.length && <p className={muted}>暂无变更记录</p>}
        {history.changes.map(r=><div key={r.id} className="break-all">
          <b>{changeKinds[r.kind]} · {r.version}</b> {r.summary}
          <p className={muted}>{formatDateTime(r.at)} · {r.source}</p>
        </div>)}
      </div>
      <div className="max-h-48 space-y-2 overflow-auto"><h4 className={muted}>最近入站调用</h4>
        {!history.calls.length && <p className={muted}>暂无调用记录</p>}
        {history.calls.map(r=><div key={r.id} className="break-all">
          {other.find(s=>s.id===r.callerId)?.name??"未知"} · {r.version||"版本未知"} · 调用 {r.requests} 次 · 5xx {r.failures} 次
          <p className={muted}>{formatDateTime(r.at)} · {r.source}</p>
        </div>)}
      </div>
    </div>}
  </section>;
}
