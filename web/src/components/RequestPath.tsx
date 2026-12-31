"use client";

import {useEffect,useRef,useState} from "react";
import {createPortal} from "react-dom";
import {ArrowRight,Route,X} from "lucide-react";
import {apiFetch,formatDateTime as stamp} from "@/lib/ui-types";
import type {PathDetail,PathList} from "@/lib/request-path";
import {Pagination} from "./ui/Pagination";

const muted="text-xs leading-5 text-slate-500 dark:text-slate-400";
const link="inline-flex items-center gap-1 text-xs font-medium text-cyan-700 hover:underline dark:text-cyan-300";
const pending="text-xs leading-5 text-amber-700 dark:text-amber-300";
const panel="space-y-2 rounded-lg border border-slate-200 p-3 dark:border-slate-700";
type Props={visit:string}|{signal:string}|{relation:{agentId:string;remote:string;port:number};days:string};
export function RequestPath(props:Props){
  const [open,set]=useState(false);
  return <><button type="button" aria-haspopup="dialog" className={link} onClick={e=>{e.stopPropagation();set(true);}}><Route size={14}/>链路溯源</button>
    {open&&createPortal(<Drawer params={props} close={()=>set(false)}/>,document.body)}</>;
}

function Drawer({params,close}:{params:Props;close:()=>void}){
  const ref=useRef<HTMLDialogElement>(null);
  const [stack,move]=useState<string[]>("visit" in params?[params.visit]:[]);
  const [page,turn]=useState(1),[error,fail]=useState("");
  const [result,set]=useState<{key:string;value:PathDetail|PathList}>();
  const id=stack.at(-1);
  const query=new URLSearchParams(id?{visit:id}:"relation" in params?
    {agent:params.relation.agentId,ip:params.relation.remote,port:String(params.relation.port),days:params.days,page:String(page)}
    :{signal:"signal" in params?params.signal:"",page:String(page)}).toString();
  const data=result?.key===query?result.value:null;
  useEffect(()=>{
    const d=ref.current!;d.showModal();return ()=>d.close();
  },[]);
  useEffect(()=>{
    const c=new AbortController();fail("");
    apiFetch<PathDetail|PathList>("/api/v1/request-path?"+query,{signal:c.signal}).then(value=>{
      if(!c.signal.aborted)set({key:query,value});
    }).catch(e=>{if(!c.signal.aborted)fail(e instanceof Error?e.message:"链路读取失败");});
    return ()=>c.abort();
  },[query]);
  return <dialog ref={ref} aria-label="链路溯源" onCancel={close} onClick={e=>{e.stopPropagation();if(e.target===e.currentTarget)close();}}
    className="m-0 ml-auto h-dvh max-h-dvh w-full max-w-2xl bg-white p-0 text-sm text-slate-900 backdrop:bg-black/50 dark:bg-slate-950 dark:text-slate-100">
    <div className="flex h-full flex-col">
      <header className="flex items-center gap-3 border-b border-slate-200 p-4 dark:border-slate-800">
        <Route size={18}/><strong>链路溯源</strong>
        {stack.length>("visit" in params?1:0)&&<button className={link} onClick={()=>move(stack.slice(0,-1))}>返回上一级</button>}
        <button className="ml-auto p-1" aria-label="关闭链路溯源" onClick={close}><X size={18}/></button>
      </header>
      <div key={query} className="min-h-0 flex-1 space-y-4 overflow-y-auto break-words p-4 sm:p-6">
        {error?<p role="alert" className="text-rose-500">{error}</p>:!data?<p role="status">正在核对请求与通信证据…</p>:
          "rows" in data?<>
            <p className={muted}>{"relation" in params?"节点到 "+params.relation.remote+" · TCP "+params.relation.port+"。同期通信仅用于排查，无法单独证明转发。":"按事件证据或同一时间窗口的错误请求核对。"} 共 {data.total} 条</p>
            {!data.rows.length&&<p>未找到保留期内可关联的访问。</p>}
            {data.rows.map(r=><button key={r.id} className={panel+" w-full text-left hover:border-cyan-600"} onClick={()=>move([r.id])}>
              <span className={muted}>{stamp(r.at)} · HTTP {r.status??"—"} · {r.basis}</span>
              <span className="block break-all">{r.method} {r.host}{r.path} <ArrowRight className="inline" size={14}/></span>
            </button>)}
            {data.total>10&&<Pagination page={page} total={data.total} pageSize={10} onPageChange={turn}/>}
          </>:<Steps data={data} stack={stack} follow={next=>move([...stack,next])}/>}
      </div>
    </div>
  </dialog>;
}

function Steps({data:d,stack,follow}:{data:PathDetail;stack:string[];follow:(id:string)=>void}){
  const confirmed=d.observations.some(o=>o.attempts?.length||o.target&&o.target.ip!==d.ip);
  const local=!!d.ip&&d.ip===d.source;
  const basis=d.basis==="proxy"?"可信代理解析":d.basis==="peer"?"直连对端":d.basis==="reported"?"采集上报 · 待核实":"来源未知";
  return <>
    <div className="space-y-1"><p className={muted}>{stamp(d.at)} · HTTP {d.status??"—"}</p>
      <h3 className="break-all font-semibold">{d.method} {d.host}{d.path}</h3></div>
    <ol className="ml-2 space-y-5 border-l border-cyan-600/40 pl-5">
      <li><b>访问来源</b><p className="font-mono">{d.source??"未观测"}</p><p className={muted}>{basis}{d.peer&&d.peer!==d.source?" · 连接对端 "+d.peer:""}</p>
        {local&&<p className={pending}>此处只能看到采集节点自身，原始客户端未确认。</p>}</li>
      <li><b>采集节点</b><p>{d.node}</p><p className={muted}>当前主网卡 {d.ip??"未上报"}{d.backendPath&&" · 后端路径 "+d.backendPath+" · 端口 "+d.backendPort}</p></li>
      <li className="space-y-3"><b>请求去向</b>
        {d.paired&&<p className={d.joined?muted:pending}>{d.joined?"不同来源的追踪标识一致":"日志和旁路按访问特征合并，缺少一致的追踪标识。请分别核对以下观测。"}</p>}
        {d.observations.map((o,i)=><div key={i} className={panel}>
          <div className={muted}>{o.source==="log"?"网关访问日志":o.source==="archive"?"历史攻击记录":"HTTP 旁路"} · {stamp(o.time)}{o.durationMs!=null?" · "+o.durationMs+" ms":""}</div>
          {o.source==="log"&&o.peer&&<p>日志记录的对端 {o.peer}</p>}
          {o.target?<p className="break-all">已观测 · {o.peer??d.peer??"对端未知"} → {o.target.ip} · TCP {o.target.port}
            {o.target.ip===d.ip?"（入口目标）":""}</p>:o.port?<p>观测端口 {o.port}</p>:null}
          {o.attempts?.map((a,j)=><p key={j}>上游尝试 {j+1} → <b>{a.ip} · {a.port}</b>
            {a.status?" · HTTP "+a.status:""}{a.durationMs!=null?" · "+a.durationMs+" ms":""}</p>)}
          {!!o.attempts?.length&&<p className={muted}>日志记录了尝试的上游地址，失败状态可能由网关生成。</p>}
          {o.partial&&<p className={pending}>部分上游地址无效或超出保留数量，列表不完整。</p>}
        </div>)}
        {!confirmed&&<p className={pending}>未观测到该请求的明确后端地址。</p>}
      </li>
      {!!d.candidates.length&&<li className="space-y-2"><b>同期内网连接 · 推断</b>
        <p className={pending}>同一节点的 TCP 会话分组覆盖请求时间，前后容差 1 秒。并发和连接复用均可能产生无关结果，即使仅一项也不能确认转发。</p>
        {d.candidates.map(r=><p key={r.ip+"/"+r.port}>{r.ip} · TCP {r.port} {r.process} {r.service}</p>)}</li>}
      {d.truncated&&<li className={muted}>同期记录较多，仅显示部分候选。</li>}
      <li className="space-y-2"><b>关联下一跳</b>
        {d.related.length?<><p className={pending}>追踪标识、节点地址和时间吻合，可能属于同一调用。标识可能复用，请核对上下游。</p>
          {d.related.map(r=><button key={r.id} disabled={stack.includes(r.id)} className={link+" block break-all text-left"} onClick={()=>follow(r.id)}>
            {r.node} · {r.method} {r.host}{r.path} · HTTP {r.status??"—"} <ArrowRight size={14}/></button>)}</>:<p className={muted}>没有足够证据继续关联下一跳。</p>}
      </li>
    </ol>
  </>;
}
