"use client";

import {RequestPath} from "./RequestPath";
import {useEffect,useRef,useState} from "react";
import {Fingerprint,X} from "lucide-react";
import type {SensitivePage} from "@/app/api/v1/businesses/sensitive/route";
import {apiFetch,FACT_STATUS_LABEL,getDataTypeLabel} from "@/lib/ui-types";
import {windowMs} from "@/lib/business-health";
import {EndpointSnapshot} from "./EndpointPackets";
import { Pagination, PageViewport, usePageData } from "./ui/Pagination";

const tabs={all:"全部响应",seen:"已识别凭据",missing:"未识别凭据"};
type Filter=keyof typeof tabs;
type Props={at:number;expected:number;demo:boolean;close:()=>void;onFact?:(id:string)=>void};
const time=(value:number|string)=>new Date(value).toLocaleTimeString("zh-CN",{hour12:false});
const muted="text-slate-500 dark:text-slate-400";
const action="text-cyan-700 hover:underline dark:text-cyan-300";

function example(at:number,n:number,page:number,filter:Filter):SensitivePage{
  const missing=Math.ceil(n/5),seen=n-missing;
  const indices=Array.from({length:n},(_,i)=>i).filter(i=>filter==="all"||(i%5===0)===(filter==="missing"));
  const rows=indices.slice((page-1)*10,page*10).map(i=>{
    const member=i%2===0;
    const endpoint={id:member?"members":"orders",host:member?"members.example.com":"orders.example.com",observedPort:443,business:member?"会员中心":"订单中心",
      method:member?"POST":"GET",normalizedPath:member?"/v1/members/export":"/v2/orders/{id}"};
    return {endpoint,endpointId:endpoint.id,id:String(i),anonymous:i%5===0,httpStatus:200,
      occurredAt:new Date(at-Math.floor(i*windowMs/n)).toISOString(),sensitiveTypes:member?["cn_phone"]:["email"],
      risks:[{id:endpoint.id,name:member?"集中读取高敏数据":"访问量异常激增",status:"open"}],packet:null};
  });
  return {seen,missing,total:indices.length,page,pageSize:10,rows};
}

export default function SensitiveResponses({at,expected,demo,close,onFact}:Props){
  const dialog=useRef<HTMLDialogElement>(null);
  const [filter,choose]=useState<Filter>("all");
  const [page,turn]=useState(1);
  const [expanded,expand]=useState("");
  const [data,set,paging]=usePageData<SensitivePage>(page,at,expected,demo,filter);
  const [error,fail]=useState("");
  useEffect(()=>{
    const el=dialog.current!;
    el.showModal();
    return ()=>el.close();
  },[]);
  useEffect(()=>{
    const c=new AbortController();
    expand("");fail("");
    if(demo){set(example(at,expected,page,filter));return;}
    const params=new URLSearchParams({at:String(at),auth:filter,page:String(page)});
    apiFetch<SensitivePage>("/api/v1/businesses/sensitive?"+params,{signal:c.signal,cache:"no-store"})
      .then(result=>{if(!c.signal.aborted)set(result);})
      .catch(e=>{if(!c.signal.aborted)fail(e instanceof Error?e.message:"明细读取失败");});
    return ()=>c.abort();
  },[at,expected,demo,page,filter]);
  return <dialog ref={dialog} aria-label="敏感数据响应明细" onCancel={close}
    className="m-auto max-h-[90dvh] w-[96vw] max-w-4xl overflow-auto rounded-xl border border-slate-200 bg-white p-0 text-sm text-slate-900 backdrop:bg-black/60 dark:border-slate-800 dark:bg-slate-950 dark:text-slate-100">
    <div className="sticky top-0 z-10 space-y-3 border-b border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-slate-950">
      <div className="flex items-center gap-2">
        <Fingerprint size={18} className="text-violet-500"/>
        <h2 className="font-semibold">敏感数据响应{demo?" · 演示":""}</h2>
        <span className={"text-xs tabular-nums "+muted}>{time(at-windowMs)} – {time(at)}</span>
        <button aria-label="关闭明细" className="ml-auto p-1" onClick={close}><X size={18}/></button>
      </div>
      <p className={"text-xs leading-relaxed "+muted}>已归属业务的成功响应命中 L3 / L4 字段，每次响应只计一次。凭据识别仅反映采集点所见，不能据此判定越权。</p>
      <div className="grid grid-cols-3 gap-2">
        {(Object.keys(tabs) as Filter[]).map(k=><button key={k} aria-pressed={filter===k}
          onClick={()=>{turn(1);choose(k);dialog.current?.scrollTo(0,0);}}
          className="flex flex-wrap items-center justify-between gap-1 rounded-lg border border-slate-200 px-2 py-2 text-xs aria-pressed:border-cyan-600 aria-pressed:bg-cyan-500/10 aria-pressed:text-cyan-700 sm:px-4 dark:border-slate-800 dark:aria-pressed:border-cyan-500 dark:aria-pressed:text-cyan-300">
          {tabs[k]}<b className="text-lg tabular-nums">{data?(k==="all"?data.seen+data.missing:data[k]).toLocaleString():"—"}</b>
        </button>)}
      </div>
    </div>
    <div className="px-4">
      {error?<p role="alert" className="py-6 text-rose-500">{error}</p>:!data?<p role="status" className="py-6">正在读取响应明细…</p>:<>
        {data.seen+data.missing!==expected&&<p className="pt-3 text-xs text-amber-600">窗口内的记录或业务归属有更新，卡片原计 {expected} 次，当前共 {data.seen+data.missing} 次。</p>}
        {!data.rows.length&&<p className={"py-10 text-center "+muted}>此时间段内没有符合条件的响应</p>}
        <PageViewport page={data.page} pageSize={data.pageSize} total={data.total} loading={paging} className="divide-y divide-slate-200 dark:divide-slate-800">
          {data.rows.map(v=>{
            const ep=v.endpoint;
            return <div key={v.id} className="space-y-2 py-4">
              <div className="flex flex-wrap items-center gap-2">
                <strong className="break-all">{ep.business}</strong>
                <span className={"text-xs "+(v.anonymous?"text-amber-600 dark:text-amber-400":muted)}>{v.anonymous?tabs.missing:tabs.seen}</span>
                <span className={"ml-auto text-xs tabular-nums "+muted}>{time(v.occurredAt)} · HTTP {v.httpStatus}</span>
              </div>
              <p className="break-all font-mono text-xs">{ep.method} {ep.host}{ep.observedPort?":"+ep.observedPort:""}{ep.normalizedPath}</p>
              <div className="flex flex-wrap items-center gap-2 text-xs">
                {v.sensitiveTypes.length?v.sensitiveTypes.map(t=><span key={t} className="rounded bg-violet-500/10 px-2 py-1 text-violet-700 dark:text-violet-300">{getDataTypeLabel(t)}</span>):<span className={muted}>本次未记录具体类型</span>}
                {!v.risks.length&&<span className={muted}>无关联风险</span>}
                {v.risks.map(r=><button key={r.id} className={action} onClick={()=>{close();onFact?.(r.id);}}>{r.name}{!demo && " · "+(FACT_STATUS_LABEL[r.status]??r.status)}</button>)}
                {!demo&&<RequestPath visit={v.id}/>}
              {v.packet?<button className={"ml-auto "+action} aria-expanded={expanded===v.id}
                  onClick={()=>expand(expanded===v.id?"":v.id)}>{expanded===v.id?"收起报文":"查看报文"}</button>:demo?<button className={"ml-auto "+action} onClick={()=>{close();onFact?.(ep.id);}}>查看模拟报文</button>:<span className={"ml-auto "+muted}>无可用报文</span>}
              </div>
              {expanded===v.id&&v.packet&&<div className="rounded-lg border border-slate-200 p-3 text-xs dark:border-slate-800">
                <EndpointSnapshot endpoint={ep} url={"/api/v1/endpoints/"+encodeURIComponent(ep.id)+"/packets"}
                  row={{...v.packet,occurredAt:v.occurredAt,httpStatus:v.httpStatus,endpoint:ep,request:{},state:"packet"}}/>
              </div>}
            </div>;
          })}
        </PageViewport>
        <Pagination page={paging?page:data.page} pageSize={data.pageSize} total={data.total} compact onPageChange={turn}/>
      </>}
    </div>
  </dialog>;
}
