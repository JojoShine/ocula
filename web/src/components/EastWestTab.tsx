"use client";

import {RequestPath} from "./RequestPath";
import {useEffect,useRef,useState} from "react";
import dynamic from "next/dynamic";
import {ArrowRight,RefreshCw} from "lucide-react";
import type {EastWestPage,Filter,View} from "@/lib/east-west";
import {apiFetch,formatDateTime as stamp,formatTraffic as bytes} from "@/lib/ui-types";
import {useReadOnly} from "@/lib/read-only";
import {Input} from "./ui/Input";
import {Select} from "./ui/Select";
import {PageViewport,Pagination,usePageData} from "./ui/Pagination";
import {MarkButton} from "./TrafficMarks";

const Baselines=dynamic(()=>import("./BaselinesTab"));
const tabs:Record<View,string>={overview:"流量总览",graph:"业务依赖拓扑",links:"通信关系",alerts:"异常通信",policy:"访问策略",coverage:"采集覆盖"};
const decisions:Record<string,string>={review:"待确认",allow:"已授权",deny:"禁止 · 仅提醒"};
const filters:Record<Filter,string>={all:"全部关系",new:"新增关系",cross:"跨业务",gateway:"可能经网关转发",internal:"其他内网通信",unbound:"业务待核对",
  deviation:"基线偏离",fanout:"集中连接",review:"待确认",allow:"已授权",deny:"禁止"};
const muted="text-xs leading-5 text-slate-500 dark:text-slate-400";
const link="text-sm text-cyan-700 hover:underline dark:text-cyan-300";
const warn="text-amber-700 dark:text-amber-300";
const panel="rounded-xl border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900";
const button="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 px-3 py-2 text-xs hover:border-cyan-600 disabled:opacity-50 dark:border-slate-700";
const url="/api/v1/east-west";
const errorText=(e:unknown)=>e instanceof Error?e.message:"请求失败，请重试";
type Row=EastWestPage["rows"][number];
function Policy({r,done}:{r:Row;done:()=>void}){
  const [editing,edit]=useState(false),[decision,choose]=useState(r.decision),[note,setNote]=useState("");
  const [busy,wait]=useState(false),[error,fail]=useState("");
  async function save(){
    wait(true);fail("");
    try{
      await apiFetch(url,{method:"POST",body:JSON.stringify({agentId:r.agentId,subject:r.subject,revision:r.revision,decision,note})});
      edit(false);done();
    }catch(e){fail(errorText(e));}finally{wait(false);}
  }
  if(!editing)return <button className={button} onClick={()=>edit(true)}>设置策略</button>;
  return <div className="flex w-full flex-wrap items-center gap-2">
    <p className={"w-full "+muted}>仅核对本节点到此 IP、协议和端口的通信。禁止策略从保存后开始提醒，不下发防火墙规则。</p>
    <Select size="sm" className="w-44" ariaLabel="访问策略" options={Object.entries(decisions).map(([value,label])=>({value,label}))} value={decision} onChange={choose}/>
    <Input containerClassName="min-w-40 flex-1" aria-label="处置依据" placeholder="填写策略依据" value={note} maxLength={240} onChange={e=>setNote(e.target.value)}/>
    <button className={button} disabled={busy||!note.trim()} onClick={save}>保存策略</button>
    <button className={button} disabled={busy} onClick={()=>edit(false)}>取消</button>
    {error&&<p role="alert" className="text-rose-500">{error}</p>}
  </div>;
}

export default function EastWestTab({onConfigure}:{onConfigure:(id:string)=>void}){
  const readOnly=useReadOnly();
  const [peer,inspect]=useState<Row>();
  const [view,tab]=useState<View>("overview"),[days,period]=useState("1"),[filter,select]=useState<Filter>("all");
  const [q,search]=useState(""),[edge,focus]=useState(""),[page,turn]=useState(1);
  const [revision,refresh]=useState(0),[error,fail]=useState("");
  const [data,set,paging]=usePageData<EastWestPage>(page,view,days,filter,q,edge,revision);
  function open(v:View,f:Filter="all",key=""){
    tab(v);turn(1);select(f);focus(key);if(!key)search("");
  }
  const requested=useRef(0);
  const reload=()=>refresh(n=>n+1);
  useEffect(()=>{
    const c=new AbortController();
    fail("");
    const timer=setTimeout(()=>{
      const params=new URLSearchParams({view,days,filter,q,edge,page:String(page)});
      if(revision!==requested.current)params.set("refresh","1");
      apiFetch<EastWestPage>(url+"?"+params,{signal:c.signal}).then(v=>{if(!c.signal.aborted){requested.current=revision;set(v);}})
        .catch(e=>{if(!c.signal.aborted){set(undefined);fail(errorText(e));}});
    },q?250:0);
    return ()=>{c.abort();clearTimeout(timer);};
  },[view,days,filter,q,edge,page,revision,set]);
  if(peer)return <section className="space-y-3">
    <button className={link} onClick={()=>{inspect(undefined);reload();}}>← 返回东西向流量</button>
    <Baselines peer={peer}/>
  </section>;
  const s=data?.summary;
  return <section className="space-y-4 text-sm">
    <div className="flex flex-wrap items-center justify-between gap-3">
      <div role="group" aria-label="东西向流量视图" className="flex flex-wrap gap-1 rounded-lg bg-slate-100 p-1 dark:bg-slate-900">
        {(Object.keys(tabs) as View[]).map(v=><button key={v} aria-pressed={view===v} onClick={()=>open(v)}
          className="rounded-md px-3 py-2 font-medium text-slate-600 aria-pressed:bg-white aria-pressed:text-cyan-700 aria-pressed:shadow-sm dark:text-slate-400 dark:aria-pressed:bg-slate-800 dark:aria-pressed:text-cyan-300">
          {tabs[v]}{v==="alerts"&&!!s?.alerts&&<span className={"ml-2 "+warn}>{s.alerts}</span>}</button>)}
      </div>
      <div className="flex items-center gap-2">
        <Select size="sm" ariaLabel="分析周期" value={days} options={[{value:"1",label:"近 24 小时"},{value:"7",label:"近 7 天"}]}
          onChange={v=>{period(v);turn(1);focus("");}}/>
        <button className={button} onClick={reload} aria-label="刷新分析"><RefreshCw size={15}/>刷新</button>
      </div>
    </div>
    {s&&view==="overview"&&<>
      <div className={panel+" grid grid-cols-2 gap-4 p-4 md:grid-cols-3 xl:grid-cols-5"}>
        {([
          ["内网通信关系",s.links,s.targets+" 个目标 IP · "+s.services+" 个服务","links"],
          ["收发总量",bytes(s.tx+s.rx),"发送 "+bytes(s.tx)+" · 接收 "+bytes(s.rx),"graph"],
          ["待核实关系",s.alerts,s.deviation+" 条基线偏离 · "+s.violations+" 条违反策略","alerts"],
          ["业务待核对",s.unbound,s.shared+" 条参考其他节点归属","links","unbound"],
          ["上报节点",s.reporting+" / "+s.nodes,s.missing+" 台 SSH 主机待核对","coverage"],
        ] satisfies [string,string|number,string,View,Filter?][]).map(([title,value,detail,v,f])=>
          <button className="space-y-1 text-left hover:text-cyan-600" key={title} onClick={()=>open(v,f)}>
            <span className={muted}>{title}</span><strong className={"block text-2xl tabular-nums "+(v==="alerts"&&value?warn:"")}>{value}</strong>
            <span className={muted}>{detail}</span>
          </button>)}
      </div>
      <div className="flex flex-wrap gap-4">
        {(["new","cross","fanout","gateway"] as const).map(f=><button key={f} className={link} onClick={()=>open("links",f)}>{filters[f]} {s[f]}</button>)}
      </div>
    </>}
    <p className={muted}>{
      view==="coverage"?"按探针主网卡 IP 匹配未暂停的 SSH 主机。多网卡、别名或仅经网关观测的主机需人工核对，SSH 指标无法提供完整会话。":
      view==="policy"?"按当前观测关系核对策略。已授权仅消除新增和跨业务提示，基线偏离、集中连接仍会提醒。禁止仅提示后续命中。":
      view==="alerts"?"按关系合并提示。新增需节点已观测至少一天，集中连接指同一节点在 5 分钟内首次连接至少 8 个内网 IP 或同一地址的 8 个端口。请核对发布和巡检记录。":
      "按发起节点、内网目标 IP、协议和端口汇总。UDP 方向按首包推测。网关连接可能是入口转发，不计入跨业务提示。未经过探针的连接不可见。"
    }</p>
    <div className="flex flex-wrap items-center gap-2">
      {view!=="coverage"&&<Select size="sm" className="w-44" ariaLabel="关系筛选" value={filter}
        options={(Object.keys(filters) as Filter[]).map(value=>({value,label:filters[value]}))} onChange={v=>{select(v);turn(1);}}/>}
      <Input containerClassName="min-w-44 flex-1" aria-label="搜索通信关系" placeholder={view==="coverage"?"主机名、IP":"业务、节点、IP、端口或进程"}
        value={q} maxLength={96} onChange={e=>{search(e.target.value);turn(1);}}/>
      {edge&&<button className={link} onClick={()=>open("graph")}>返回依赖拓扑</button>}
      {data&&<span className={muted}>共 {data.total} 条 · {stamp(new Date(data.now).toISOString())}</span>}
    </div>
    {error?<p role="alert" className="text-rose-500">{error}</p>:!data?<p role="status">正在汇总内网通信与基线…</p>:
      <div className={panel}>
        <PageViewport page={page} pageSize={12} total={data.total} loading={paging} className="divide-y divide-slate-200 dark:divide-slate-800">
          {!data.total&&<p className="p-6">当前范围没有匹配记录。{!data.summary.links&&view!=="coverage"&&<button className={link} onClick={()=>open("coverage")}>核对采集覆盖</button>}</p>}
          {data.coverage.map((n,i)=><div key={i} className="flex flex-wrap items-center justify-between gap-3 p-4">
            <b>{n.name} · {n.host??"地址未知"}</b>
            <span className={n.windows?muted:warn}>{n.ssh?"SSH 主机 · 未匹配上报地址":n.windows?n.windows+" 个窗口 · "+n.incomplete+" 个有丢弃 · 最近 "+stamp(n.last):"期间无会话窗口"}</span>
            {!readOnly&&n.agentId&&<button className={link} onClick={()=>onConfigure(n.agentId)}>采集设置</button>}
          </div>)}
          {data.graph.map(g=><button key={g.key} onClick={()=>open("links",filter,g.key)}
            className="grid w-full items-center gap-3 break-words p-4 text-left hover:bg-cyan-500/5 md:grid-cols-[1fr_1fr_1fr]">
            <span><b>{g.gateway?"可能经网关转发":g.source??g.node}</b><span className={"block "+muted}>{g.node}</span></span>
            <span className="flex items-center gap-2 text-cyan-700 dark:text-cyan-300"><span className="h-px flex-1 bg-cyan-500/40"/>{bytes(g.tx)} 发 · {bytes(g.rx)} 收<ArrowRight size={16}/></span>
            <span><b>{g.target}</b> · {g.links} 条关系 {!!g.alerts&&<span className={warn}> · {g.alerts} 待核实</span>}
              <span className={"block "+muted}>{g.services.join("、")}{g.links>3?" 等":""}</span></span>
          </button>)}
          {data.rows.map(r=><article key={r.agentId+r.subject} className="space-y-2 break-words p-4">
            <div className="grid items-center gap-2 lg:grid-cols-[1fr_1.2fr_1fr_auto]">
              <div><strong>{r.node}</strong><p className={muted}>{r.gateway?"可能经网关转发":r.source??"来源业务待核对"} · {r.process??"进程未确定"}</p></div>
              <div><strong className="font-mono text-cyan-700 dark:text-cyan-300">→ {r.remote} · {r.protocol} {r.port}</strong>
                <p className={muted}>{[r.target,r.service,r.ownership].filter(Boolean).join(" · ")}</p></div>
              <div className="tabular-nums">发 {bytes(r.tx)} · 收 {bytes(r.rx)}<p className={muted}>最近 {stamp(r.at)}</p></div>
              <span className={r.violated?"text-rose-500":muted}>{decisions[r.decision]}</span>
            </div>
            {!!r.reasons.length&&<p className={r.priority>=3?"text-rose-500":warn}>{r.reasons.join(" · ")}</p>}
            {r.pending>0&&<p>{r.reason} · {stamp(r.lastDeviation)} <button className={link} onClick={()=>inspect(r)}>查看行为基线</button></p>}
            <details className={muted}><summary className="cursor-pointer">观测依据与策略记录</summary>
              <p>近 7 天首次观察 {stamp(r.first)} · {r.groups} 个会话分组 · 5 分钟发送峰值 {bytes(r.peak)} · 可学习窗口 {r.learned} 个 {r.domain&&" · "+r.domain}</p>
              {r.note&&<p>{stamp(r.updated)} · {r.note}</p>}
            </details>
            {r.protocol==="TCP"&&<RequestPath relation={r} days={days}/>}
            {!readOnly&&<div className="flex flex-wrap items-center gap-2">
              <MarkButton target={r} label="标记归属" refresh={reload}/><Policy r={r} done={reload}/>
            </div>}
          </article>)}
        </PageViewport>
        {data.total>12&&<Pagination page={page} total={data.total} pageSize={12} onPageChange={turn} className="px-4"/>}
      </div>}
  </section>;
}
