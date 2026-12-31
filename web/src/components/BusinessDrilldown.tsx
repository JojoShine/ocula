"use client";

import {RequestPath} from "./RequestPath";
import {useEffect,useRef,useState} from "react";
import {ArrowUpRight,X} from "lucide-react";
import type {BusinessRecords} from "@/app/api/v1/workbench/business/route";
import {windowMs} from "@/lib/business-health";
import {apiFetch,SEVERITY_BADGE_CLASS,SEVERITY_LABEL} from "@/lib/ui-types";
import {EndpointPackets,PacketDetail} from "./EndpointPackets";
import {Pagination} from "./ui/Pagination";

export type BusinessScope={business:string;name:string;at:number;view:BusinessRecords["view"];expected:number};
const titles={risks:"待处置风险",requests:"API 访问记录",failures:"API 访问记录 · 5xx"};
const muted="text-xs text-slate-500 dark:text-slate-400";
const link="inline-flex items-center gap-1 text-xs text-cyan-700 hover:underline dark:text-cyan-300";
const stamp=(t:number|string)=>new Date(t).toLocaleString("zh-CN",{month:"2-digit",day:"2-digit",hour12:false,hour:"2-digit",minute:"2-digit",second:"2-digit"});
type Endpoint=BusinessRecords["rows"][number]["endpoint"];
function Path({ep}:{ep:Endpoint}){
  return <code className="block break-all text-xs"><b>{ep.method}</b> {ep.host}{ep.observedPort?":"+ep.observedPort:""}{ep.normalizedPath}</code>;
}

export function BusinessDrilldown({scope,close,onFact}:{scope:BusinessScope;close:()=>void;onFact:(id:string)=>void}){
  const {business,name,at,view,expected}=scope;
  const dialog=useRef<HTMLDialogElement>(null);
  const [page,turn]=useState(1),[opened,expand]=useState("");
  const [history,show]=useState<Endpoint>();
  const [data,set]=useState<BusinessRecords>(),[error,fail]=useState("");
  useEffect(()=>{
    const el=dialog.current!;
    el.showModal();
    return ()=>el.close();
  },[]);
  useEffect(()=>{
    const c=new AbortController();
    const query=new URLSearchParams({business,view,at:String(at),page:String(page)});
    apiFetch<BusinessRecords>("/api/v1/workbench/business?"+query,{signal:c.signal,cache:"no-store"})
      .then(r=>{if(!c.signal.aborted)set(r);})
      .catch(e=>{if(!c.signal.aborted)fail(e instanceof Error?e.message:"读取失败");});
    return ()=>c.abort();
  },[business,view,at,page]);
  return <dialog ref={dialog} aria-label={titles[view]} onCancel={e=>{if(e.target===e.currentTarget)close();}}
    className="m-auto mr-0 h-dvh max-h-dvh w-full max-w-3xl overflow-auto border-l border-slate-200 bg-white p-0 text-sm tabular-nums text-slate-900 backdrop:bg-black/60 dark:border-slate-800 dark:bg-slate-950 dark:text-slate-100">
    <div className="sticky top-0 z-10 space-y-2 border-b border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-slate-950">
      <div className="flex items-center gap-3">
        <h2 className="font-semibold">{titles[view]}</h2>
        <span className={muted}>共 {data?.total??expected} 条</span>
        <button className="ml-auto p-1" aria-label="关闭业务明细" onClick={close}><X size={18}/></button>
      </div>
      <p className="break-all">{name}</p>
      {view!=="risks"&&<p className={muted}>{stamp(at-windowMs)} – {stamp(at)} · 不含健康检查</p>}
      {data&&data.total!==expected&&<p className={muted}>看板显示 {expected} 条，当前记录或业务归属已有更新。</p>}
    </div>
    {error?<p role="alert" className="p-4 text-rose-500">{error}</p>:!data?<p className="p-4" role="status">正在加载…</p>:<>
      {!data.total&&<p className="p-6 text-center">暂无符合条件的记录</p>}
      <div className="divide-y divide-slate-200 dark:divide-slate-800">
        {data.view==="risks"?data.rows.map(f=><button key={f.id} className="block w-full space-y-2 p-4 text-left hover:bg-slate-400/5" onClick={()=>onFact(f.id)}>
          <span className="flex flex-wrap items-center gap-2">
            <span className={"rounded border px-2 py-0.5 text-xs "+SEVERITY_BADGE_CLASS[f.severity]}>{SEVERITY_LABEL[f.severity]??f.severity}</span>
            <time className={muted}>{stamp(f.lastSeenAt)}</time><span className={link+" ml-auto"}>查看风险<ArrowUpRight size={14}/></span>
          </span>
          <strong className="block break-all">{f.title}</strong>
          <Path ep={f.endpoint}/>
        </button>):data.rows.map(v=><section key={v.id} className="space-y-2 p-4">
          <div className="flex flex-wrap items-center gap-2 text-xs">
            <time>{stamp(v.occurredAt)}</time>
            <b className={(v.httpStatus??0)>=400?"text-rose-600 dark:text-rose-300":""}>HTTP {v.httpStatus??"—"}</b>
            <span className={muted}>{v.bytes.toLocaleString()} B</span>
            <RequestPath visit={v.id}/><button className={link+" ml-auto"} onClick={()=>show(v.endpoint)}>接口全部访问记录<ArrowUpRight size={14}/></button>
          </div>
          <Path ep={v.endpoint}/>
          <button className={link} aria-expanded={opened===v.id} onClick={()=>expand(opened===v.id?"":v.id)}>
            {opened===v.id?"收起":v.packet?"查看本次报文":"查看访问摘要"}
          </button>
          {opened===v.id&&<div className="text-xs"><PacketDetail endpoint={v.endpoint} url={"/api/v1/endpoints/"+encodeURIComponent(v.endpoint.id)+"/packets"}
            row={{...v,link:v.packet??undefined}}/></div>}
        </section>)}
      </div>
      {data.totalPages>1&&<Pagination compact {...data} onPageChange={n=>{turn(n);set(undefined);expand("");dialog.current?.scrollTo(0,0);}}/>}
    </>}
    {history&&<EndpointPackets initialVisits endpoint={history} close={()=>show(undefined)}/>}
  </dialog>;
}
