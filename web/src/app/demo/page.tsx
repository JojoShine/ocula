"use client";

import dynamic from "next/dynamic";
import {useEffect,useMemo,useRef,useState} from "react";
import {ArrowRight,ChevronDown,RotateCcw,X} from "lucide-react";
import {AssetViews} from "@/components/AssetViews";
import {AppShell} from "@/components/AppShell";
import {BusinessHealthTab} from "@/components/BusinessHealthTab";
import type {ErrorWindow} from "@/components/ServerErrors";
import {appPath} from "@/lib/app-path";
import type {NavTabId} from "@/lib/ui-types";
import {behavior,findings,graphSample,network,services} from "./samples";
import {brief,coverage,go,initial,messages,risks,routeFromHash,tabs,type Change,type Props} from "./experience";
import {actions,button,link,muted,Numbers} from "./Explorer";
import {Review} from "./Review";
import {Attacks,Events,External,Guard,Inbox} from "./Events";
import {Assets,Checks,Fields,Machines} from "./Inventory";
import {EastWest,Members,Outbound,Rules} from "./Settings";

const Topology=dynamic(()=>import("@/components/BusinessTopology").then(m=>m.BusinessTopology));
const Graph=dynamic(()=>import("@/components/GraphExplorerTab"));
const Behavior=dynamic(()=>import("@/components/BehaviorTab").then(m=>m.BehaviorTab));
const Network=dynamic(()=>import("@/components/NetworkTab").then(m=>m.NetworkTab));

const scenarios=[
  ["排查订单 5xx","定位异常接口，核对去重次数与上游耗时","assets","orders"],
  ["核实弱口令告警","对照 HTTP 状态码与业务登录结果","attack-attempts","payments"],
  ["复核集中读取","查看模拟报文和字段，检查会员导出权限","facts","members"],
  ["跟进第三方告警","核对命中规则，关联事件并查看处置进度","external-alerts","crs"],
  ["完成一次事件处置","认领、观察恢复、手动结案，回看工作台","incidents","members"],
  ["体验主动自查","从安全响应头检查进入加固建议","scans","delivery"],
] as const;
const dialogStyle="m-auto max-h-[85dvh] w-[92vw] max-w-xl space-y-4 overflow-y-auto rounded-2xl border border-slate-200 bg-white p-5 text-sm text-slate-900 shadow-xl backdrop:bg-slate-950/60 dark:border-slate-800 dark:bg-slate-900 dark:text-slate-100";

function Controls({reset}:{reset:()=>void}) {
  const menu=useRef<HTMLDialogElement>(null);
  return <>
    <button className="inline-flex shrink-0 items-center gap-1 rounded-md bg-cyan-500/10 px-2 py-2 text-xs font-medium text-cyan-800 hover:bg-cyan-500/20 dark:text-cyan-300"
      onClick={()=>menu.current?.showModal()} aria-haspopup="dialog"><span className="hidden xl:inline">模拟数据 · </span>体验场景<ChevronDown size={14}/></button>
    <dialog ref={menu} className={dialogStyle} aria-label="体验场景">
      <header className="flex items-center justify-between"><h2 className="text-lg font-semibold">选择体验场景</h2>
        <button className="p-2" aria-label="关闭场景" onClick={()=>menu.current?.close()}><X size={18}/></button></header>
      <p className={muted}>所有业务、报文和操作均为模拟。切换菜单可保留进度，刷新或退出后恢复初始数据。</p>
      <div className="divide-y divide-slate-200 dark:divide-slate-800">
        {scenarios.map(([title,desc,tab,id])=><button key={title} className="flex w-full items-center gap-3 px-2 py-3 text-left hover:bg-cyan-500/5"
          onClick={()=>{menu.current?.close();go(tab,id);}}>
          <span className="flex-1"><strong className="block font-medium">{title}</strong><span className={muted}>{desc}</span></span>
          <ArrowRight size={16} className="text-cyan-600"/>
        </button>)}
      </div>
      <button className={button} onClick={()=>{menu.current?.close();reset();}}><RotateCcw size={15}/>重置演示</button>
    </dialog>
  </>;
}

function Errors({scope,close}:{scope:ErrorWindow;close:()=>void}) {
  const ref=useRef<HTMLDialogElement>(null);
  useEffect(()=>{
    const el=ref.current!;
    el.showModal();
    return ()=>el.close();
  },[]);
  const [raw,setRaw]=useState(false);
  const failures=scope.expected;
  const timeout=Math.round(failures*186/213);
  const multiplier=raw?2:1;
  return <dialog ref={ref} aria-label="5xx 错误明细" className={dialogStyle} onCancel={close}>
    <header className="flex items-center gap-3"><h2 className="text-lg font-semibold">5xx 错误明细</h2>
      <span className={muted}>{scope.minutes} 分钟 · 模拟数据</span>
      <button className="ml-auto p-1" onClick={close} aria-label="关闭错误明细"><X size={18}/></button></header>
    <div className={actions}>{["去重请求","原始观测"].map((label,i)=><button className={button+" aria-pressed:border-cyan-600 aria-pressed:text-cyan-600"} key={label}
      aria-pressed={raw===!!i} onClick={()=>setRaw(!!i)}>{label}</button>)}</div>
    <Numbers values={[[raw?"原始观测":"错误请求",multiplier*failures],["504 网关超时",multiplier*timeout],["500 服务异常",multiplier*(failures-timeout)]]}/>
    {failures?<><p className={muted}>同一次请求由应用和网关分别记录，按请求去重。</p>
      <button className={link+" break-all"} onClick={()=>go("assets","orders")}>订单中心 · GET {services[0].path}<ArrowRight size={14}/></button></>:<p>此时间段未发现 5xx。</p>}
  </dialog>;
}

function DemoContent({tab,...props}:Props & {tab:NavTabId}) {
  const {id,state}=props;
  const {health,inventory}=useMemo(()=>coverage(state),[state]);
  const graph=useMemo(()=>({...graphSample,graph:(q:URLSearchParams)=>graphSample.graph(q,risks(state))}),[state]);
  const [filter,setFilter]=useState(services.find(s=>s.id===id)?.id??"");
  const [errors,inspect]=useState<ErrorWindow>();
  const openAsset=(id:string)=>go("assets",id);
  const openFact=(id:string)=>go("facts",id);
  switch(tab){
    case "health": return <>
      {errors&&<Errors scope={errors} close={()=>inspect(undefined)}/>}
      <BusinessHealthTab sample={health} sampleBrief={brief(state)} sampleErrors={inspect}
        onTask={id=>go("incidents",id)} onOpen={id=>go("businesses",id)} onFact={openFact}
        onNavigateTab={(target,priority)=>go(target,priority?target==="facts"?"confirmed":"impact":"")}
        onIncidents={s=>go("incidents",s.id)}/>
    </>;
    case "topology": return <Topology data={inventory} filter={filter} change={setFilter} inspect={openAsset}/>;
    case "graph": return <Graph sample={graph} initialAssetId={services.find(s=>s.id===id)?.id}
      initialDataType={findings.find(f=>f.dataType===id)?.dataType} onSelectAsset={openAsset} onSelectFact={openFact}/>;
    case "behavior": return <><div className="mb-2"><button className={link} onClick={()=>go("baselines",id)}>查看行为基线 <ArrowRight size={14}/></button></div>
      <Behavior sample={behavior} onSelectFact={openFact} initialEndpoint={id}/></>;
    case "east-west": return <EastWest {...props}/>;
    case "network":
    case "observations": return <>
      <div className={actions}>
        <AssetViews section="主机设备" secondary onChange={()=>go("devices")}/>
        <button className={link} onClick={()=>go(tab==="network"?"observations":"network")}>
          {tab==="network"?"异常外联":"流量概览"} <ArrowRight size={14}/>
        </button>
      </div>
      {tab==="network"?<Network sample={network}/>:<Outbound {...props}/>}
    </>;
    case "facts": return <Review {...props}/>;
    case "attack-attempts": return <Review {...props} attempts/>;
    case "incidents": return <Events {...props}/>;
    case "alerts": return <Events {...props} alerts/>;
    case "inbox": return <Inbox {...props}/>;
    case "external-alerts": return <External {...props}/>;
    case "attack-events": return <Attacks id={id}/>;
    case "ip-guard": return <Guard {...props}/>;
    case "assets": return <Assets {...props}/>;
    case "businesses": return <Assets {...props} business/>;
    case "field-review": return <Fields {...props}/>;
    case "baselines": return <Fields {...props} baseline/>;
    case "agents": return <Machines {...props} agent/>;
    case "devices": return <Machines {...props}/>;
    case "monitors": return <Checks {...props}/>;
    case "scans": return <Checks {...props} scan/>;
    case "collectors": return <Rules {...props}/>;
    case "engines": return <Rules {...props} engine/>;
    case "members": return <Members {...props}/>;
  }
}

export default function DemoPage(){
  const [state,setState]=useState(initial);
  const [route,setRoute]=useState(()=>routeFromHash(""));
  const [version,refresh]=useState(0);
  useEffect(()=>{
    function sync(){
      setRoute(routeFromHash(window.location.hash));
      document.querySelector("main")?.scrollTo(0,0);
    }
    sync();
    window.addEventListener("hashchange",sync);
    return ()=>window.removeEventListener("hashchange",sync);
  },[]);
  const change:Change=(target,message,patch)=>setState(old=>({...old,...patch,log:[{target,message},...old.log].slice(0,100)}));
  const data=brief(state);
  const unread=messages.filter(m=>!state.flags["read_"+m.id]).length;
  return <AppShell activeTab={route.tab} demoTabs={tabs} username="演示访客" onTabChange={go}
    demoControls={<Controls reset={()=>{setState(initial);refresh(n=>n+1);go("health");}}/>}
    backHome={()=>go("health")} onLogout={()=>window.location.assign(appPath()||"/")}
    badges={{incidents:data.total,facts:data.categories.vulnerabilities,inbox:unread,
      "attack-attempts":data.categories.attack,"external-alerts":data.pendingExternal}}>
    <DemoContent key={version+"/"+route.tab+"/"+route.id} {...route} state={state} change={change}/>
  </AppShell>;
}
