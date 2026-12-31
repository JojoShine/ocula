"use client";

import React,{useEffect,useState} from "react";
import dynamic from "next/dynamic";
import { ArrowLeft, Settings2, Activity, ArrowRight } from "lucide-react";
import {apiFetch,formatDateTime} from "@/lib/ui-types";
import type { ObservationView } from "./ObservationsTab";

const loading=()=> <p role="status" className="p-4 text-sm text-slate-500">正在加载分析…</p>;
const ApiBehavior=dynamic(()=>import("./BehaviorTab").then(m=>m.BehaviorTab),{loading});
const UserBehavior=dynamic(()=>import("./IdentityPanel").then(m=>m.UserBehavior),{loading});
const Baselines=dynamic(()=>import("./BaselinesTab"),{loading});
const Network=dynamic(()=>import("./NetworkTab").then(m=>m.NetworkTab),{loading});
const Observations=dynamic(()=>import("./ObservationsTab"),{loading});

type Tab="network"|"behavior"|"observations"|"baselines";
type View=Exclude<ObservationView,"quality">|"network"|"api"|"baselines"|"identity";
const behavior={api:"API 行为",profiles:"用户画像",reading:"敏感数据行为",baselines:"行为基线",traffic:"流量分类"};
const outbound={network:"流量概览",peers:"外联记录",links:"通信拓扑",egress:"异常外联"};
const tools={allows:"外联白名单",marks:"标记规则",suggest:"待标记",identity:"身份与权限"};
const action="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 px-3 py-2 text-xs hover:border-cyan-600 dark:border-slate-700";

type Pulse={objects:number;urgent:number;windows:number;latest:string|null};
function BaselineNotice({open}:{open:()=>void}){
  const [data,set]=useState<Pulse|null>();
  useEffect(()=>{
    const controller=new AbortController();
    const load=()=>apiFetch<Pulse>("/api/v1/baselines?summary=1",{signal:controller.signal})
      .then(v=>{if(!controller.signal.aborted)set(v);})
      .catch(()=>{if(!controller.signal.aborted)set(null);});
    void load();
    const timer=setInterval(load,300000);
    return ()=>{clearInterval(timer);controller.abort();};
  },[]);
  if(data===undefined)return null;
  const tone=data?.urgent?"border-rose-400/50 bg-rose-500/5 text-rose-700 dark:text-rose-300":
    data?.objects?"border-amber-400/50 bg-amber-500/5 text-amber-800 dark:text-amber-300":"border-slate-400/30 text-slate-600 dark:text-slate-300";
  return <button type="button" onClick={open} className={"flex shrink-0 flex-wrap items-center gap-x-3 gap-y-1 rounded-lg border px-4 py-3 text-left text-sm "+tone}>
    <Activity size={16}/><strong>近 24 小时基线偏离</strong>
    <span role="status">{data?data.objects?`${data.objects} 个对象待核实 · ${data.urgent} 个重点及以上`:"暂无待核实偏离":"摘要暂不可用"}</span>
    {!!data?.latest&&<span className="text-xs text-slate-600 dark:text-slate-400">{data.windows} 个窗口 · 最近 {formatDateTime(data.latest)}</span>}
    <span className="ml-auto inline-flex items-center gap-1 text-xs font-medium">查看基线<ArrowRight size={14}/></span>
  </button>;
}

export function AnalysisWorkspace({tab,username,navigate,onFact,onConfigure,onGuard}:{
  tab:Tab;username:string;navigate:(tab:Tab)=>void;onFact:(id:string)=>void;onConfigure:(id?:string)=>void;onGuard?:()=>void;
}){
  const [view,choose]=useState<View>(tab==="network"?"network":tab==="observations"?"egress":tab==="baselines"?"baselines":"api");
  const [agent,setAgent]=useState("");
  const [query,setQuery]=useState("");
  const [origin,back]=useState<{view:View;query:string;agent:string}>();
  function open(next:View,q="",node=agent){
    choose(next);setQuery(q);setAgent(node);back(undefined);
    navigate(next==="network"?"network":next==="baselines"?"baselines":next in outbound||next==="allows"?"observations":"behavior");
  }
  function explore(next:View,q="",node=agent){
    open(next,q,node);back({view,query,agent});
  }
  const external=tab==="network"||tab==="observations";
  const selected=view==="allows"?origin?.view??"egress":view==="identity"?"profiles":view==="suggest"||view==="marks"?"traffic":view;
  const tool=external?"allows":selected==="traffic"?"marks":selected==="profiles"?"identity":null;
  return <section className="flex min-h-0 flex-1 flex-col gap-4 text-sm">
    <div className="flex shrink-0 flex-wrap items-center justify-between gap-2">
      <div role="group" aria-label={external?"网络流量视图":"行为分析视图"} className="flex max-w-full flex-wrap gap-1 rounded-lg bg-slate-100 p-1 dark:bg-slate-900">
        {Object.entries(external?outbound:behavior).map(([id,label])=><button key={id} type="button" aria-pressed={selected===id}
          onClick={()=>open(id as View)} className="rounded-md px-3 py-2 font-medium text-slate-600 hover:text-cyan-700 aria-pressed:bg-white aria-pressed:text-cyan-700 aria-pressed:shadow-sm dark:text-slate-400 dark:aria-pressed:bg-slate-800 dark:aria-pressed:text-cyan-300">{label}</button>)}
      </div>
      {tool&&view!==tool&&<button className={action} onClick={()=>explore(tool)}><Settings2 size={14}/>{tools[tool]}</button>}
    </div>
    {!external&&view!=="baselines"&&<BaselineNotice open={()=>open("baselines","recent")}/>}
    {origin&&<div className="flex shrink-0 items-center gap-3">
      <button className={action} onClick={()=>open(origin.view,origin.query,origin.agent)}><ArrowLeft size={14}/>返回{{...behavior,...outbound,...tools}[origin.view]}</button>
      {view in tools&&<strong>{tools[view as keyof typeof tools]}</strong>}
    </div>}
    <div key={view} className="min-h-0 flex-1 lg:overflow-y-auto">
      {view==="network"?<Network username={username} agent={agent} setAgent={setAgent} onConfigure={onConfigure}/>:view==="api"?<ApiBehavior onSelectFact={onFact}/>:view==="baselines"?<Baselines initialRecent={query==="recent"}/>:view==="identity"?<UserBehavior/>:
        <Observations view={view} agent={agent} setAgent={setAgent} initialQuery={query} onExplore={explore} onConfigure={onConfigure} onGuard={onGuard}/>}
    </div>
  </section>;
}
