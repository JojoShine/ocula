"use client";

import {RequestPath} from "./RequestPath";
import {useEffect,useRef,useState} from "react";
import {ChevronDown,CircleAlert,X} from "lucide-react";
import type {ErrorReport,ErrorVisits} from "@/app/api/v1/workbench/errors/route";
import {apiFetch} from "@/lib/ui-types";
import {Select} from "./ui/Select";
import {Pagination} from "./ui/Pagination";
import {EndpointSnapshot} from "./EndpointPackets";

const labels={api:"全部 API",assigned:"已关联业务",unassigned:"未关联业务",static:"静态资源"};
type Group=keyof typeof labels;
export type ErrorWindow={at:number;minutes:number;expected:number;business?:string;agent?:string;label?:string;group?:Group};
const url="/api/v1/workbench/errors?";
const stamp=(ms:number|string)=>new Date(ms).toLocaleString("zh-CN",{month:"2-digit",day:"2-digit",hour12:false,hour:"2-digit",minute:"2-digit",second:"2-digit"});
const muted="text-xs text-slate-500 dark:text-slate-400";
const link="text-cyan-700 hover:underline dark:text-cyan-300";
const pill="rounded-md border border-slate-200 px-2.5 py-1.5 text-xs tabular-nums aria-pressed:border-cyan-500 aria-pressed:bg-cyan-500/10 aria-pressed:text-cyan-700 dark:border-slate-700 dark:aria-pressed:text-cyan-300";

function useResults<T>(query:string):{data?:T;error?:string}{
  const [result,set]=useState<{key:string;data?:T;error?:string}>();
  useEffect(()=>{
    const c=new AbortController();
    apiFetch<T>(url+query,{signal:c.signal,cache:"no-store"})
      .then(data=>{if(!c.signal.aborted)set({key:query,data});})
      .catch(e=>{if(!c.signal.aborted)set({key:query,error:e instanceof Error?e.message:"明细读取失败"});});
    return ()=>c.abort();
  },[query]);
  return result?.key===query?result:{};
}

function Records({ep,query}:{ep:ErrorReport["items"][number];query:string}){
  const [page,turn]=useState(1),[opened,open]=useState("");
  const {data,error}=useResults<ErrorVisits>(query+"&endpoint="+encodeURIComponent(ep.id)+"&page="+page);
  if(!data)return <p role="status" className="p-3">{error||"正在读取访问记录…"}</p>;
  return <div className="divide-y divide-slate-200 rounded-lg bg-slate-50 px-3 text-xs dark:divide-slate-800 dark:bg-slate-900">
    {data.rows.length===0&&<p className="py-3">此时段的访问记录已更新，请刷新看板。</p>}
    {data.rows.map(v=><div key={v.id} className="space-y-2 py-3">
      <div className="flex flex-wrap items-center gap-2">
        <time>{stamp(v.occurredAt)}</time>
        <b className="text-rose-600 dark:text-rose-300">HTTP {v.httpStatus}</b>
        <span>{v.node}</span>
        <span className={muted}>{v.network?(v.log?"网络与日志已合并":"网络采集"):v.log?"访问日志":"访问摘要"} · {v.bytes.toLocaleString()} B</span>
        {v.folded&&<span className={muted}>双源配对 · 请求统计已剔除本条日志</span>}
        {v.paired&&<span className={muted}>双源配对 · 按本条网络记录计数</span>}
        <RequestPath visit={v.id}/>
        {v.packet?<button className={"ml-auto "+link} aria-expanded={opened===v.id} onClick={()=>open(opened===v.id?"":v.id)}>{opened===v.id?"收起报文":v.packet.fullRaw?"查看完整报文":"查看本次报文"}</button>
          :<span className={"ml-auto "+muted}>{v.log&&!v.network?"日志未提供正文":"本次未留存报文或已过期"}</span>}
      </div>
      {opened===v.id&&v.packet&&<EndpointSnapshot preferRaw endpoint={ep} url={"/api/v1/endpoints/"+encodeURIComponent(ep.id)+"/packets"}
        row={{...v.packet,occurredAt:v.occurredAt,httpStatus:v.httpStatus,endpoint:ep,request:{},state:"packet"}}/>}
    </div>)}
    {data.totalPages>1&&<Pagination compact {...data} onPageChange={n=>{open("");turn(n);}}/>}
  </div>;
}

export function ServerErrors({scope,close}:{scope:ErrorWindow;close:()=>void}){
  const dialog=useRef<HTMLDialogElement>(null);
  const {at,business,agent,expected,label}=scope;
  const [group,change]=useState<Group>(scope.group??"api");
  const [minutes,period]=useState(scope.minutes);
  const [status,code]=useState<number>();
  const [raw,showRaw]=useState(false);
  const [sort,order]=useState("count"),[page,turn]=useState(1),[expanded,expand]=useState("");
  const base=new URLSearchParams({view:raw?"raw":"requests",at:String(at),minutes:String(minutes),group,...(business?{business}:{}),
    ...(agent?{agent}:{}),...(status?{status:String(status)}:{})});
  const {data,error}=useResults<ErrorReport>(base+"&sort="+sort+"&page="+page);
  function reset(n=1){turn(n);expand("");dialog.current?.scrollTo(0,0);}
  useEffect(()=>{
    const el=dialog.current!;
    el.showModal();
    return ()=>el.close();
  },[]);
  return <dialog ref={dialog} aria-label="5xx 错误明细" onCancel={close}
    className="m-auto mr-0 h-dvh max-h-dvh w-full max-w-4xl overflow-auto border-l border-slate-200 bg-white p-0 text-sm tabular-nums text-slate-900 backdrop:bg-black/60 dark:border-slate-800 dark:bg-slate-950 dark:text-slate-100">
    <div className="sticky top-0 z-10 space-y-2 border-b border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-slate-950">
      <div className="flex items-center gap-2">
        <CircleAlert size={18} className="shrink-0 text-amber-500"/>
        <h2 className="font-semibold">5xx 错误明细</h2>
        {label&&<span className={"truncate "+muted}>{label}</span>}
        <button aria-label="关闭错误明细" className="ml-auto p-1" onClick={close}><X size={18}/></button>
      </div>
      <div className="flex flex-wrap items-center gap-2">
        <span className={muted}>{stamp(at-minutes*60000)} – {stamp(at)}</span>
        <Select ariaLabel="查看时段" className="ml-auto w-28" size="sm" value={String(minutes)}
          onChange={value=>{period(Number(value));code(undefined);reset();}}
          options={[...new Set([scope.minutes,5,60,1440,10080])].sort((a,b)=>a-b).map(n=>({
            value:String(n),label:n===10080?"7 天":n>=60?n/60+" 小时":n+" 分钟",
          }))}/>
      </div>
    </div>
    <div className="space-y-4 p-4">
      <div className="flex flex-wrap gap-2">
        {(Object.keys(labels) as Group[]).filter(k=>!business||k==="assigned"||k==="static").map(k=>
          <button className={pill} key={k} aria-pressed={group===k} onClick={()=>{change(k);code(undefined);reset();}}>
            {labels[k]}　<b>{data?.totals[k].toLocaleString()??"—"}</b></button>)}
      </div>
      {error?<p role="alert" className="text-rose-500">{error}</p>:!data?<p role="status" className={muted}>正在汇总错误接口…</p>:<>
        <div className="flex flex-wrap items-center gap-2">
          <button className={pill} aria-pressed={!raw} onClick={()=>{showRaw(false);code(undefined);reset();}}>去重请求</button>
          <button className={pill} aria-pressed={raw} onClick={()=>{showRaw(true);code(undefined);reset();}}>原始观测</button>
          <span className={muted}>{raw?"展示折算前的记录":data.possible?"估算扣除 "+data.possible.toLocaleString()+" 条配对日志":"当前范围无重复日志扣减"}</span>
        </div>
        {!raw&&minutes===scope.minutes&&group===(scope.group??"api")&&expected!==data.totals[group]&&
          <p className="text-xs text-amber-600">窗口内的记录或归属已有更新，原计 {expected} 次，当前 {data.totals[group]} 次。</p>}
        <div className="flex flex-wrap items-center gap-2">
          <button className={pill} aria-pressed={!status} onClick={()=>{code(undefined);reset();}}>全部 5xx</button>
          {data.codes.map(([s,n])=><button className={pill} key={s} aria-pressed={status===s} onClick={()=>{code(s);reset();}}>
            <b className="text-rose-600 dark:text-rose-300">{s}</b>　{n.toLocaleString()} 次</button>)}
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <b>{data.failures.toLocaleString()} {raw?"条观测":"次错误"} · {data.total.toLocaleString()} 个{group==="static"?"资源":"接口"}</b>
          <Select ariaLabel="错误排序" className="ml-auto w-36" size="sm" value={sort}
            onChange={value=>{order(value);reset();}}
            options={[{value:"count",label:"错误次数最多"},{value:"rate",label:"错误率最高"},{value:"last",label:"最近发生"}]}/>
        </div>
        <details className={muted+" leading-5"}>
          <summary className="cursor-pointer">如何去重？</summary>
          在同一节点和已配置的单一入口内，按业务、客户端类型、路径、方法、状态码、时间和响应大小配对。兼容分块传输和静态文件名脱敏。每条网络记录只匹配一条日志，保留未匹配记录。
          缺少共同请求 ID 时，配对结果为估算。按网络记录的时间和资源类型计数，切换到原始观测可核对两侧。
        </details>
        <p className={muted}>{status?"已筛选 HTTP "+status+"，分子只计该状态码。":""}错误率按该{group==="static"?"资源":"接口"}的已知状态码计算。展开查看访问记录及本次留存报文。</p>
        {!data.items.length&&<p className="py-10 text-center">该范围内没有符合条件的 5xx 响应</p>}
        <div className="divide-y divide-slate-200 dark:divide-slate-800">
          {data.items.map(ep=><section key={ep.id} className="pb-1">
            <button className="flex w-full items-center gap-3 py-4 text-left hover:bg-slate-400/5" aria-expanded={expanded===ep.id}
              onClick={()=>expand(expanded===ep.id?"":ep.id)}>
              <span className="min-w-0 flex-1 space-y-1">
                <span className="block break-all text-xs">{ep.imageHint&&<b className="text-amber-600">疑似图片资源 · </b>}{ep.business??"未关联业务"} · {ep.host}{ep.observedPort?":"+ep.observedPort:""}</span>
                <code className="block break-all"><b className="text-cyan-700 dark:text-cyan-300">{ep.method}</b> {ep.normalizedPath}</code>
                <span className={"block "+muted}>HTTP {ep.codes.join(" / ")} · 最近 {stamp(ep.last)}{ep.paired?" · 双源配对 "+ep.paired+" 次":""}{raw&&ep.folded?" · 重复日志 "+ep.folded+" 条":""}</span>
              </span>
              <span className="shrink-0 text-right"><strong className="block text-rose-600 dark:text-rose-300">{(ep.failures*100/ep.known).toFixed(2)}%</strong>
                <span className={muted}>{ep.failures.toLocaleString()} / {ep.known.toLocaleString()} 次</span></span>
              <ChevronDown size={16} className={expanded===ep.id?"rotate-180":""}/>
            </button>
            {expanded===ep.id&&<Records ep={ep} query={base.toString()}/>}
          </section>)}
        </div>
        {data.totalPages>1&&<Pagination compact {...data} onPageChange={reset}/>}
      </>}
    </div>
  </dialog>;
}
