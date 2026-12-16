"use client";

import { useState } from "react";
import { ArrowRight, Boxes, Cable, Globe, Network, Server, X } from "lucide-react";
import { dependencies, elevated } from "@/lib/diagnosis";
import { buildTopology, type TopologyNode } from "@/lib/business-topology";
import type { Inventory } from "@/lib/business";
import { Select } from "./ui/Select";

const muted = "text-xs text-slate-500 dark:text-slate-400";
const headings = ["API 资产","业务系统","关联资源"];
const empty = ["暂无已归属 API","暂无业务系统","暂无关联资源"];
const left = [0,36.5,73];
const width = 27;

function tone(node:TopologyNode) {
  if (node.alerts || ["异常","采集失败","业务故障","运行异常"].includes(node.state)) return "bg-rose-500";
  if (node.state==="业务空闲") return "bg-sky-500";
  if (["正常","运行正常"].includes(node.state)) return "bg-emerald-500";
  return node.state ? "bg-amber-500" : "bg-sky-500";
}

function CallPaths({data,focus,select}:{data:Inventory;focus:string;select:(id:string)=>void}) {
  const links=data.links??[];
  const systems=new Map(data.systems.map(s=>[s.id,s]));
  const resources=new Map(data.resources.map(r=>[r.key,r]));
  const name=(id:string)=>systems.get(id)?.name??"未知业务";
  const {upstream,downstream}=dependencies(links,focus);
  const visible=links.filter(l=>!focus || l.businessId===focus || l.callerId===focus ||
    upstream.includes(l.businessId) || downstream.includes(l.callerId));
  const node=(id:string)=>{
    const s=systems.get(id);
    return <button className={"rounded-lg border px-3 py-2 text-left font-medium hover:border-cyan-500 "+
      (s?.state==="资源异常"?"border-rose-500 text-rose-600 dark:text-rose-300":focus===id?"border-cyan-500 bg-cyan-500/10":"border-slate-300 dark:border-slate-700")}
      onClick={()=>select(id===focus?"":id)}>{name(id)}</button>;
  };
  return <section className="space-y-3 border-b border-slate-200 pb-4 dark:border-slate-800">
    <div className="flex flex-wrap items-center justify-between gap-2">
      <h3 className="font-semibold">业务调用链路</h3>
      <span className={muted}>近 24 小时 · 红色表示调用错误率偏高或业务、资源异常</span>
    </div>
    {focus && <p className="break-words text-xs leading-6">
      潜在受影响上游 · {upstream.map(name).join("、")||"未观测到"}　 下游依赖 · {downstream.map(name).join("、")||"未观测到"}
    </p>}
    {!visible.length && <p className={muted}>暂无调用汇总。可从被调业务详情记录实测调用，或由授权采集源上报。</p>}
    <div className="max-h-96 space-y-2 overflow-auto">
      {visible.map((l,i)=>{
        const hops=l.monitorIds.map(id=>resources.get("monitor:"+id));
        const alert=elevated(l)||hops.some(r=>r?.alerts || r?.state==="异常") ||
          [l.callerId,l.businessId].some(id=>["业务故障","运行异常"].includes(systems.get(id)?.state??""));
        return <div key={i} className={"flex flex-wrap items-center gap-2 rounded-xl border p-3 "+
          (alert?"border-rose-500/40 bg-rose-500/5":"border-slate-200 dark:border-slate-800")}>
          {node(l.callerId)}
          {hops.map((r,j)=><span key={j} className="inline-flex min-w-0 items-center gap-2">
            <ArrowRight size={15} className="shrink-0"/>
            <span className="break-all text-xs">{r?r.name+" · "+r.state:"节点已移除"}</span>
          </span>)}
          <ArrowRight size={15}/>{node(l.businessId)}
          <span className={"ml-auto text-xs tabular-nums "+(alert?"text-rose-700 dark:text-rose-300":muted)}>
            {l.requests.toLocaleString()} 次调用 · 5xx {l.failures.toLocaleString()} 次（{(l.failures*100/l.requests).toFixed(2)}%）
          </span>
        </div>;
      })}
    </div>
    {!!visible.length && <p className={muted}>箭头表示上报的调用方向和网络节点顺序。未提供节点时仅显示两端。上游范围按依赖推算，需结合事件核实。</p>}
  </section>;
}

export function BusinessTopology({data,filter,change,inspect}:{
  data:Inventory;filter:string;change:(id:string)=>void;inspect:(id:string)=>void;
}) {
  const [picked,pick] = useState("");
  const columns = buildTopology(data,filter);
  const [apis,systems,resources] = columns;
  const selected = columns.flat().find(n=>n.key===picked);
  const height = Math.max(300,...columns.map(col=>col.length*88));
  const centers = systems.map((_,i)=>height*(i+.5)/systems.length);
  const y = (col:number,i:number) => {
    const nodes = columns[col];
    if (col!==1 && nodes.length===1 && nodes[0].owners.length===1) {
      const owner = systems.findIndex(s=>s.key===nodes[0].owners[0]);
      if (owner>=0) return centers[owner];
    }
    return height*(i+.5)/nodes.length;
  };
  function active(n:TopologyNode,col:number) {
    return !selected || n.key===picked || (col===1 ? selected.owners.includes(n.key) : n.owners.includes(picked));
  }
  function card(n:TopologyNode,col:number) {
    const Icon = col===0?Cable:col===1?Boxes:n.type.startsWith("SNMP")?Network:["探针","SSH"].includes(n.type)?Server:Globe;
    const color = col===1 ? "bg-cyan-500/10 text-cyan-700 dark:text-cyan-300" :
      col===0 ? "bg-indigo-500/10 text-indigo-600 dark:text-indigo-300" : "bg-slate-100 text-slate-600 dark:bg-slate-800 dark:text-slate-300";
    const border = picked===n.key ? "border-cyan-500 ring-2 ring-cyan-500/25" :
      col===1 || selected && active(n,col) ? "border-cyan-400/70" : "border-slate-200 dark:border-slate-700";
    return <button type="button" aria-pressed={picked===n.key} title={[n.detail,n.state].filter(Boolean).join(" · ")}
      onClick={()=>pick(n.key===picked?"":n.key)}
      className={"flex h-[72px] w-full min-w-0 items-center gap-2 rounded-xl border bg-white px-3 text-left shadow-sm transition hover:border-cyan-500 focus-visible:outline-cyan-500 dark:bg-slate-900 "+border+(active(n,col)?"":" opacity-50")}>
      <span className={"grid size-8 shrink-0 place-items-center rounded-lg "+color}><Icon size={17}/></span>
      <span className="min-w-0 flex-1">
        <span className="flex items-center gap-1.5"><strong className="truncate">{n.title}</strong>
          <span className={"ml-auto size-2 shrink-0 rounded-full "+tone(n)} aria-label={n.state||"API 资产"}/></span>
        <span className={muted+" mt-1 block truncate"}>{n.summary}</span>
      </span>
    </button>;
  }
  const choices = selected ? data.systems.filter(b=>selected.owners.includes(b.id)) : [];
  const info = selected && <div aria-live="polite" className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-cyan-500/30 bg-cyan-500/5 p-3">
    <div className="min-w-0 break-all">
      <strong>{selected.type} · {selected.title}</strong>
      <p className={muted+" mt-1"}>{[selected.state,selected.detail,selected.summary].filter(Boolean).join(" · ")}</p>
    </div>
    <div className="flex flex-wrap items-center gap-2">
      {choices.map(b=><button className="inline-flex items-center gap-1 rounded-lg border border-cyan-500/40 px-2 py-1 text-cyan-700 dark:text-cyan-300"
        key={b.id} onClick={()=>inspect(b.id)}>查看 {b.name}<ArrowRight size={13}/></button>)}
      <button aria-label="取消高亮" className="rounded-md p-1.5 hover:bg-slate-400/15" onClick={()=>pick("")}><X size={16}/></button>
    </div>
  </div>;
  return <section className="space-y-4 rounded-xl border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-slate-900">
    <div className="flex flex-wrap items-center justify-between gap-3">
      <Select ariaLabel="选择拓扑业务系统" className="w-52 max-w-full" value={filter}
        onChange={id=>{pick("");change(id);}} options={[{value:"",label:"全部业务系统"},...data.systems.map(b=>({value:b.id,label:b.name}))]}/>
      <p className={muted}>{apis.reduce((n,a)=>n+(a.count??0),0)} 个 API · {systems.length} 个业务 · {resources.length} 项资源 · {resources.filter(r=>r.owners.length>1).length} 项共享</p>
    </div>
    <CallPaths data={data} focus={selected?.type==="业务"?selected.key:filter} select={id=>{pick("");change(id);}}/>
    <div className={muted+" flex flex-wrap items-center gap-x-4 gap-y-2"}>
      <span>下图展示 API 归属和资源关联，点击节点高亮关联项。</span>
      {[["正常","bg-emerald-500"],["异常或风险","bg-rose-500"],["缺少数据或暂停","bg-amber-500"]].map(([label,c])=>
        <span className="inline-flex items-center gap-1.5" key={label}><span className={"size-2 rounded-full "+c}/>{label}</span>)}
    </div>
    {!systems.length ? <p className="py-8 text-center">暂无匹配的业务系统，请在业务系统中配置规则和关联资源。</p> :
      <div className="business-topology">
        <div className="topology-graph rounded-xl border border-slate-200 bg-slate-50 p-4 dark:border-slate-800 dark:bg-slate-950/60">
          <div className="mb-2 flex justify-between">{columns.map((col,i)=>
            <h3 key={i} className="font-medium" style={{width:width+"%"}}>{headings[i]} <span className={muted}>· {col.length}</span></h3>)}</div>
          <div className="relative" style={{height}}>
            <svg role="img" aria-label="API 归属和资源关联图" className="absolute inset-0 h-full w-full" viewBox={"0 0 1000 "+height} preserveAspectRatio="none">
              {[0,2].flatMap(col=>columns[col].flatMap((n,i)=>systems.flatMap((s,j)=>{
                if(!n.owners.includes(s.key)) return [];
                const highlight = selected && (picked===n.key || picked===s.key);
                const x1 = (col===0?width:left[2])*10;
                const x2 = (left[1]+(col===0?0:width))*10;
                const mid = (x1+x2)/2;
                const d = "M"+x1+" "+y(col,i)+" C"+mid+" "+y(col,i)+" "+mid+" "+centers[j]+" "+x2+" "+centers[j];
                return <path key={n.key+s.key} d={d} fill="none" vectorEffect="non-scaling-stroke" strokeWidth={highlight?2.5:1.5}
                  className={highlight?"stroke-cyan-500":selected?"stroke-slate-400/20":col===0?"stroke-indigo-400":"stroke-cyan-600/60"}/>;
              })))}
            </svg>
            {columns.map((col,c)=><div key={c} style={{left:left[c]+"%",width:width+"%"}} className="absolute inset-y-0">
              {!col.length && <div className={muted+" grid h-full place-items-center"}>{empty[c]}</div>}
              {col.map((n,i)=><div key={n.key} className="absolute w-full" style={{top:y(c,i)-36}}>{card(n,c)}</div>)}
            </div>)}
          </div>
        </div>
        <div className="topology-list space-y-4">
          {systems.map(s=><section key={s.key} className="space-y-2">
            {card(s,1)}
            {picked===s.key && info}
            <div className="ml-4 space-y-2 border-l-2 border-cyan-500/40 pl-3">
              {[0,2].map(c=>{
                const linked=columns[c].filter(n=>n.owners.includes(s.key));
                return <div className="space-y-2" key={c}><h4 className={muted}>{linked.length?headings[c]:empty[c]}</h4>
                  {linked.map(n=><div className="space-y-1" key={n.key}>{card(n,c)}{picked===n.key && info}</div>)}
                </div>;
              })}
            </div>
          </section>)}
        </div>
        <div className="topology-selection mt-3">{info}</div>
      </div>}
  </section>;
}
