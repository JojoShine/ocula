"use client";

import { useEffect,useState,type ReactNode } from "react";
import { apiFetch,formatDateTime,formatTraffic } from "@/lib/ui-types";
import {ServerErrors,type ErrorWindow} from "./ServerErrors";
import { Select } from "./ui/Select";

const periods=[{value:"",label:"实时总览"},{value:"1",label:"近 1 小时"},{value:"24",label:"近 24 小时"},{value:"168",label:"近 7 天"}];
type Scope={business:string;hours:string};
type Counts={requests:number;known:number;failures:number;sensitive:number;bytes:number;risks:number};
type Row=Counts&{path:string};
type Report={total:Counts;operation:Row[];security:Row[];at:string};
const url="/api/v1/workbench/scope";

export function WorkbenchScope({scope,change,children}:{
  scope:Scope;change:(scope:Scope)=>void;children:(filters:ReactNode)=>ReactNode;
}){
  const [systems,setSystems]=useState<{id:string;name:string}[]>([]);
  const [failed,setFailed]=useState(false);
  useEffect(()=>{
    const controller=new AbortController();
    apiFetch<{businesses:typeof systems}>(url,{signal:controller.signal}).then(r=>setSystems(r.businesses))
      .catch(()=>{if(!controller.signal.aborted)setFailed(true);});
    return ()=>controller.abort();
  },[]);
  const {hours,business}=scope;
  const filters=(
    <div className="flex w-full min-w-0 items-center gap-2 sm:w-auto">
      <Select ariaLabel="看板业务" size="sm" className="min-w-0 flex-1 sm:w-48 sm:flex-none" disabled={failed}
          value={business} onChange={id=>change({business:id,hours:hours||"24"})}
          options={[{value:"",label:failed?"业务列表读取失败":"全部业务"},...systems.map(s=>({value:s.id,label:s.name}))]}/>
      <Select ariaLabel="统计时段" size="sm" className="w-32" value={hours} options={periods}
          onChange={value=>change({business:value?business:"",hours:value})}/>
    </div>
  );
  if (!hours) return children(filters);
  return <section className="space-y-4 p-3 text-sm sm:p-5">
    <header className="flex flex-wrap items-center justify-between gap-3">
      <h1 className="text-xl font-semibold">综合看板</h1>
      {filters}
    </header>
    <ScopedReport key={business+":"+hours} scope={scope}/>
  </section>;
}

function ScopedReport({scope}:{scope:Scope}){
  const [errors,inspect]=useState<ErrorWindow>();
  const [data,setData]=useState<Report>();
  const [error,fail]=useState("");
  useEffect(()=>{
    const controller=new AbortController();
    apiFetch<Report>(url+"?"+new URLSearchParams(scope),{signal:controller.signal}).then(setData)
      .catch(e=>{if(!controller.signal.aborted)fail(e.message);});
    return ()=>controller.abort();
  },[scope]);
  if(!data)return <p role="status" className="p-5 text-sm">{error||"正在统计 API 数据…"}</p>;
  const {total:t}=data;
  const metrics=[
    ["API 请求",t.requests],["流量",formatTraffic(t.bytes)],["5xx 响应",t.failures],
    ["5xx 占比",t.known?(100*t.failures/t.known).toFixed(2)+"%":"—"],
    ["涉及敏感数据的请求",t.sensitive],["待处置风险",t.risks],
  ] as const;
  return <>
    {errors&&<ServerErrors scope={errors} close={()=>inspect(undefined)}/>}
    <dl className="grid grid-cols-2 overflow-hidden rounded-xl border border-slate-200 bg-white sm:grid-cols-3 xl:grid-cols-6 dark:border-slate-800 dark:bg-slate-900">
      {metrics.map(([label,value])=><div key={label} className="min-w-0 p-4">
        <dt className="text-xs text-slate-500 dark:text-slate-400">{label}</dt>
        <dd className={"mt-1 break-words text-xl font-semibold tabular-nums "+(label==="待处置风险"&&t.risks?"text-rose-600 dark:text-rose-400":"")}>{String(label).startsWith("5xx")?
            <button className="text-cyan-700 hover:underline dark:text-cyan-300" onClick={()=>inspect({at:+new Date(data.at),
              minutes:Number(scope.hours)*60,business:scope.business||undefined,group:scope.business?"assigned":"api",expected:t.failures})}>
              {value.toLocaleString()} <span className="text-xs">明细 ↗</span></button>:value.toLocaleString()}</dd>
      </div>)}
    </dl>
    <div className="grid items-start gap-4 xl:grid-cols-2">
      <Ranking rows={data.operation}/>
      <Ranking rows={data.security} security/>
    </div>
    <p className="text-xs leading-5 text-slate-500 dark:text-slate-400">截至 {formatDateTime(data.at)} · 按 API 当前归属统计。5xx 占比仅统计有状态码的请求。风险按最近命中时间统计，涉及敏感数据不代表已泄露。</p>
  </>;
}

function Ranking({rows,security=false}:{rows:Row[];security?:boolean}){
  return <section className="min-w-0 divide-y divide-slate-200 overflow-hidden rounded-xl border border-slate-200 bg-white dark:divide-slate-800 dark:border-slate-800 dark:bg-slate-900">
    <h2 className="flex items-center justify-between p-4 font-semibold">{security?"待处置风险与敏感访问":"访问量最高的接口"}<span className="text-xs font-normal text-slate-500 dark:text-slate-400">前 10</span></h2>
    {!rows.length&&<p className="p-6 text-center text-slate-500">该范围内暂无{security?"待处置风险或敏感访问":"访问记录"}</p>}
    {rows.map(row=><div key={row.path} className="space-y-1 px-4 py-3">
      <code className="break-all text-xs">{row.path}</code>
      <p className="text-xs tabular-nums text-slate-600 dark:text-slate-400">{security?
        <>待处置 {row.risks} 条 · 敏感访问 {row.sensitive} 次</>:<>请求 {row.requests} 次 · 5xx {row.failures} 次 · {formatTraffic(row.bytes)}</>}</p>
    </div>)}
  </section>;
}
