"use client";

import dynamic from "next/dynamic";
import { useEffect, useState } from "react";
import { Activity, ArrowRight, Radio, ShieldAlert } from "lucide-react";
import { AppShell } from "@/components/AppShell";
import { BusinessHealthTab } from "@/components/BusinessHealthTab";
import { MethodBadge } from "@/components/ui/MethodBadge";
import { appPath } from "@/lib/app-path";
import type { NavTabId } from "@/lib/ui-types";
import { agents, behavior, demoSecurity, findings, graphSample, health, inventory, network, overview, services } from "./samples";

const Overview = dynamic(() => import("@/components/OverviewTab").then(m=>m.OverviewTab));
const Topology = dynamic(() => import("@/components/BusinessTopology").then(m=>m.BusinessTopology));
const Graph = dynamic(() => import("@/components/GraphExplorerTab"));
const Behavior = dynamic(() => import("@/components/BehaviorTab").then(m=>m.BehaviorTab));
const Network = dynamic(() => import("@/components/NetworkTab").then(m=>m.NetworkTab));

const tabs = ["health","overview","incidents","topology","assets","graph","facts","behavior","network","agents"] as const satisfies readonly NavTabId[];
type Tab = typeof tabs[number];
const card = "min-w-0 rounded-xl border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900";
const muted = "text-xs leading-5 text-slate-500 dark:text-slate-400";
const action = "inline-flex items-center gap-1 text-sm font-medium text-cyan-700 hover:underline dark:text-cyan-300";

function go(tab:NavTabId, id="") {
  window.location.hash = tab+(id?"/"+id:"");
}

function DemoContent({tab,id}:{tab:Tab;id:string}) {
  const [filter,setFilter]=useState(id);
  const [report]=useState(overview);
  const openAsset=(id:string)=>go("assets",id);
  const openFact=(id:string)=>go("facts",id);
  switch(tab){
    case "health": return <BusinessHealthTab sample={health} onTask={id=>go("incidents",id)}
      sampleBrief={{tasks:findings.map(({service:s,rule})=>({id:s.id,businessName:s.name,importance:s.importance,
        severity:"high",stage:"working",assignee:s.owner,openedAt:new Date(Date.now()-600000).toISOString(),
        endedAt:null,uncertain:false,title:s.failures?"订单查询错误率升高":rule.name})).reverse(),
        total:findings.length,unlinked:0,newApis:0,...demoSecurity()}} onOpen={openAsset}
      onNavigateTab={tab=>go(tab)} onIncidents={s=>go("incidents",s.id)}/>;
    case "overview": return <Overview sample={report} onSelectFact={openFact}
      onNavigateTab={(tab,context)=>go(tab,context?.assetId??context?.dataType??findings.find(f=>f.rule.code===context?.ruleCode)?.service.id)}/>;
    case "topology": return <Topology data={inventory} filter={filter} change={setFilter} inspect={openAsset}/>;
    case "graph": return <Graph sample={graphSample} initialAssetId={services.find(s=>s.id===id)?.id}
      initialDataType={findings.find(f=>f.dataType===id)?.dataType} onSelectAsset={openAsset} onSelectFact={openFact}/>;
    case "behavior": return <Behavior sample={behavior} onSelectFact={openFact} initialEndpoint={id}/>;
    case "network": return <Network sample={network}/>;
    case "agents": return <section className="space-y-4 text-sm">
      <h2 className="font-semibold">节点与采集健康 · {agents.length} 个在线</h2>
      <div className="grid gap-4 xl:grid-cols-3">
        {agents.map(a=><article key={a.mode} className={card+" space-y-5 p-5"}>
          <h3 className="flex items-center gap-2 font-semibold"><Radio className="text-cyan-500" size={18}/>{a.name}
            <span className="ml-auto text-xs text-emerald-600 dark:text-emerald-400">● 在线</span></h3>
          <div><p className={muted}>{a.mode} · {a.source}</p><strong className="mt-1 block text-xl">{a.rate}</strong></div>
          <p>{a.scope}</p>
          <button className={action} onClick={()=>go(a.mode==="sniff"?"network":"topology")}>
            {a.mode==="sniff"?"查看网络流量":"查看业务拓扑"}<ArrowRight size={14}/></button>
        </article>)}
      </div>
    </section>;
    case "incidents": {
      const incidents=findings.filter(f=>!id||f.service.id===id);
      return <section className="space-y-4 text-sm">
        <div className="flex items-center justify-between">
          <h2 className="font-semibold">{services.find(s=>s.id===id)?.name??"全部业务"} · {incidents.length} 个未结事件</h2>
          {id&&<button className={action} onClick={()=>go("incidents")}>全部事件</button>}
        </div>
        {!incidents.length&&<p className={card+" p-6"}>该业务当前没有未结事件。</p>}
        {incidents.map(({service:s,rule,reason})=><article key={s.id} className={card+" space-y-5 p-5"}>
          <h3 className="flex flex-wrap items-center gap-2 font-semibold"><Activity className="text-amber-500" size={18}/>
            {s.name} · {s.failures?"订单查询错误率升高":rule.name}
            <span className={muted}>{s.owner} · 处理中</span></h3>
          <ol className="ml-2 space-y-4 border-l border-slate-300 pl-5 dark:border-slate-700">
            <li><p className={muted}>10 分钟前 · 首次发现</p>{s.failures?"订单查询 5xx 占比超过 5%，物流跟踪依赖该接口。":"会员导出接口开始集中返回高敏字段。"}</li>
            <li><p className={muted}>5 分钟前 · 关联证据</p>{reason}</li>
            <li><p className={muted}>当前 · 排查建议</p>{rule.remediation}</li>
          </ol>
          <div className="flex flex-wrap gap-5"><button className={action} onClick={()=>openFact(s.id)}>查看风险事实 →</button>
            <button className={action} onClick={()=>go("topology",s.id)}>查看业务依赖 →</button></div>
        </article>)}
      </section>;
    }
    case "assets":
    case "facts": {
      const risk=tab==="facts";
      const items=risk?findings.map(f=>f.service):services;
      const s=items.find(s=>s.id===id)??items[0];
      const finding=findings.find(f=>f.service.id===s.id);
      return <section className="grid min-h-0 gap-4 text-sm lg:grid-cols-[minmax(16rem,1fr)_2fr] lg:overflow-y-auto">
        <div className="space-y-2">
          {items.map(item=><button key={item.id} aria-pressed={item===s}
            onClick={()=>go(tab,item.id)}
            className={card+" block w-full space-y-1.5 p-4 text-left hover:border-cyan-500 aria-pressed:border-cyan-600 aria-pressed:bg-cyan-500/10 dark:aria-pressed:border-cyan-400"}>
            <span className="block font-semibold">{item.name} {item.shadow&&<span className="text-xs text-amber-600 dark:text-amber-400">影子资产</span>}</span>
            <span className={muted}>{risk?findings.find(f=>f.service===item)?.rule.name:item.host}</span>
          </button>)}
        </div>
        <article className={card+" h-fit space-y-5 p-5 sm:p-6"}>
          <h2 className="text-lg font-semibold">{s.name} · {risk?finding?.rule.name:"业务详情"}</h2>
          <p className={muted}>{s.owner} · 生产 · {s.importance}</p>
          <div className="flex flex-wrap items-center gap-2 rounded-lg bg-slate-100 p-4 dark:bg-slate-950">
            <MethodBadge method={s.method}/><code className="break-all">{s.host}{s.path}</code>
          </div>
          <dl className="flex flex-wrap gap-x-10 gap-y-4">
            {[["5 分钟请求",s.requests.toLocaleString("zh-CN")],["5xx 响应",s.failures],["HTTPS 耗时",s.ms+" ms"]].map(([label,value])=>
              <div key={label}><dt className={muted}>{label}</dt><dd className="mt-1 text-xl font-semibold">{value}</dd></div>)}
          </dl>
          {finding&&<div className="space-y-3 border-t border-slate-200 pt-5 dark:border-slate-800">
            <h3 className="flex items-center gap-2 font-semibold"><ShieldAlert size={16} className="text-amber-500"/>{finding.rule.name}</h3>
            <p>{finding.reason}</p>
            {risk&&<><p className={muted}>脱敏样本 · {finding.label}</p>
              <code className="block break-all">{finding.field} = {finding.evidence}</code>
              <p className={muted}>处置建议</p><p>{finding.rule.remediation}</p></>}
          </div>}
          <div className="flex flex-wrap gap-5">
            <button className={action} onClick={()=>go("behavior",s.id)}>行为分析 →</button>
            <button className={action} onClick={()=>go("graph",s.id)}>知识图谱 →</button>
            {risk?<button className={action} onClick={()=>go("incidents",s.id)}>关联事件 →</button>
              :finding&&<button className={action} onClick={()=>openFact(s.id)}>查看风险事实 →</button>}
          </div>
        </article>
      </section>;
    }
  }
}

export default function DemoPage(){
  const [route,setRoute]=useState<{tab:Tab;id:string}>({tab:"health",id:""});
  useEffect(()=>{
    function sync(){
      const [name,id=""]=window.location.hash.slice(1).split("/");
      const tab=tabs.find(tab=>tab===name)??"health";
      setRoute({tab,id:services.some(s=>s.id===id)||findings.some(f=>f.dataType===id)?id:""});
      document.querySelector("main")?.scrollTo(0,0);
    }
    sync();
    window.addEventListener("hashchange",sync);
    return ()=>window.removeEventListener("hashchange",sync);
  },[]);
  return <AppShell activeTab={route.tab} demoTabs={tabs} username="演示访客" onTabChange={go}
    onLogout={()=>window.location.assign(appPath()||"/")} badges={{incidents:2,facts:2}}>
    <DemoContent key={route.tab+"/"+route.id} {...route}/>
  </AppShell>;
}
