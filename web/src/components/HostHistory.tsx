"use client";

import { useEffect, useState } from "react";
import { apiFetch } from "@/lib/ui-types";
import type { History, Point } from "@/lib/host-history";
import { rate } from "./HostMetrics";

const charts = [
  ["CPU 使用率","cpu","%"], ["内存使用率","memory","%"], ["根分区使用率","disk","%"],
  ["系统负载 · 1 分钟","load1",""], ["TCP 连接","tcp",""], ["TCP 重传","retransPerSec"," 段/秒"],
  ["网卡入站","rxBps","network"], ["网卡出站","txBps","network"],
  ["磁盘读取","readBps","io"], ["磁盘写入","writeBps","io"],
] as const;
const muted = "text-xs text-slate-500 dark:text-slate-400";
const stamp = (ms:number) => new Date(ms).toLocaleString("zh-CN",{timeZone:"Asia/Shanghai",month:"2-digit",day:"2-digit",hour:"2-digit",minute:"2-digit"});

function Chart({chart,slots,index}:{chart:typeof charts[number];slots:(Point|undefined)[];index:number}) {
  const [title,key,unit] = chart;
  const numbers = slots.map(p=>p?.[key] ?? null);
  const valid = numbers.filter(n=>n!==null);
  const peak = Math.max(...valid);
  const max = unit==="%" ? 100 : Math.max(1,peak);
  const format = (n:number|null) => n===null ? "—" : unit==="io" || unit==="network" ? rate(n,unit==="network")
    : n.toLocaleString("zh-CN",{maximumFractionDigits:2})+unit;
  const x = (i:number) => (i+0.5)*400/slots.length;
  const y = (n:number) => 76-n/max*70;
  const path = numbers.map((n,i)=>n===null ? "" : (i && numbers[i-1]!==null ? "L":"M")+x(i)+" "+y(n)).join(" ");
  const current = numbers[index];
  return <div className="min-w-0 rounded-lg border border-slate-200 p-3 dark:border-slate-800">
    <div className="flex flex-wrap items-baseline justify-between gap-1 text-xs">
      <span>{title}</span><b className="text-sm">{format(current)}</b>
    </div>
    {!valid.length ? <div className={muted+" grid h-24 place-items-center"}>暂无采样</div> :
      <svg viewBox="0 0 400 82" preserveAspectRatio="none" className="my-2 h-20 w-full text-cyan-600 dark:text-cyan-400" aria-label={title+"趋势"}>
        <path d="M0 6H400 M0 41H400 M0 76H400" stroke="currentColor" opacity=".18" strokeDasharray="4 4"/>
        <path d={path} stroke="currentColor" fill="none" strokeWidth="2" vectorEffect="non-scaling-stroke"/>
        {numbers.map((n,i)=> n!==null && (i===index || numbers[i-1]==null && numbers[i+1]==null) &&
          <circle key={i} cx={x(i)} cy={y(n)} r={i===index?4:2.5} fill="currentColor"/>)}
        <path d={"M"+x(index)+" 0V82"} stroke="currentColor" opacity=".6"/>
      </svg>}
    <div className={muted+" flex justify-between gap-1"}><span>均值 {format(valid.length ? valid.reduce((a,b)=>a+b,0)/valid.length : null)}</span>
      <span>峰值 {format(valid.length ? peak : null)}</span></div>
  </div>;
}

export function HostHistory({id,received}:{id:string;received:unknown}) {
  const [hours,setHours] = useState(1);
  const [state,setState] = useState<{query:string;data?:History}>();
  const [cursor,move] = useState<number>();
  const query = "?id="+encodeURIComponent(id)+"&hours="+hours;
  useEffect(()=>{
    const c = new AbortController();
    const load = () => apiFetch<History>("/api/v1/host-history"+query,{signal:c.signal})
      .then(data=>setState({query,data})).catch(()=>{if(!c.signal.aborted)setState({query});});
    void load();
    const timer = setInterval(load,60000);
    return ()=>{c.abort();clearInterval(timer);};
  },[query,received]);
  const data = state?.query===query ? state.data : undefined;
  const start = (data?.end ?? 0)-hours*3600000;
  const slots = Array<Point|undefined>(data ? hours*3600000/data.step : 0).fill(undefined);
  if (data) for (const p of data.points) slots[Math.round((p.time-start)/data.step)] = p;
  const last = data?.points.at(-1);
  const index = cursor ?? (last && data ? Math.round((last.time-start)/data.step) : 0);
  return <section className="space-y-4 rounded-xl border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-slate-900">
    <div className="flex flex-wrap items-center justify-between gap-2">
      <h3 className="font-semibold">历史趋势</h3>
      <div className="flex gap-1 text-xs">{[1,24,168,720].map((h,i)=>
        <button key={h} aria-pressed={hours===h} onClick={()=>{setHours(h);move(undefined);}}
          className={"rounded-md px-2.5 py-1.5 "+(hours===h?"bg-cyan-700 text-white":"hover:bg-slate-400/10")}>
          {["1 小时","24 小时","7 天","30 天"][i]}
        </button>)}</div>
    </div>
    {!data || !last ? <p className={muted}>{state?.query!==query?"读取历史中…":data?"当前时段暂无历史采样":"历史读取失败，请刷新。"}</p> : <>
      <div className={muted+" flex flex-wrap justify-between gap-2"}>
        <span>每 {data.step/60000} 分钟取均值 · {data.points.reduce((s,p)=>s+p.samples,0)} 次采样 · 缺失时段留空</span>
        <span>{stamp(start+index*data.step)} 起 · 北京时间 · {slots[index]?.samples ?? 0} 次采样</span>
      </div>
      <div>
        <input type="range" aria-label="查看历史时段" min={0} max={slots.length-1} value={index}
          className="w-full accent-cyan-600" onChange={e=>move(Number(e.target.value))}/>
        <div className={muted+" flex justify-between"}><span>{stamp(start)}</span>
          <button onClick={()=>move(undefined)} className="text-cyan-700 dark:text-cyan-300">最新采样</button><span>{stamp(data.end)}</span></div>
      </div>
      <div className="grid gap-3 sm:grid-cols-2 2xl:grid-cols-5">
        {charts.map(chart=><Chart key={chart[1]} chart={chart} slots={slots} index={index}/>)}
      </div>
    </>}
  </section>;
}
