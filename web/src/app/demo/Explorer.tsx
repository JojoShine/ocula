import {useEffect,useRef,useState,type ReactNode} from "react";
import {ArrowUpRight, Search} from "lucide-react";
import {Input} from "@/components/ui/Input";
import {MethodBadge} from "@/components/ui/MethodBadge";
import type {NavTabId} from "@/lib/ui-types";
import {go, type DemoState} from "./experience";
import type {services} from "./samples";

export const panel="min-w-0 rounded-xl border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900";
export const muted="text-xs leading-5 text-slate-500 dark:text-slate-400";
export const link="inline-flex items-center gap-1 text-sm font-medium text-cyan-700 hover:underline dark:text-cyan-300";
export const button="inline-flex min-h-9 items-center justify-center gap-1.5 rounded-lg border border-slate-300 px-3 py-1.5 text-sm font-medium transition-colors hover:border-cyan-500 hover:bg-cyan-500/5 disabled:opacity-50 dark:border-slate-700 dark:hover:border-cyan-400";
export const primary="inline-flex min-h-9 items-center justify-center gap-1.5 rounded-lg bg-cyan-700 px-3 py-1.5 text-sm font-medium text-white transition-colors hover:bg-cyan-800 dark:bg-cyan-600 dark:hover:bg-cyan-700";
export const active=" aria-pressed:border-cyan-600 aria-pressed:bg-cyan-500/10 aria-pressed:text-cyan-800 dark:aria-pressed:border-cyan-400 dark:aria-pressed:text-cyan-300";
export const actions="flex flex-wrap items-center gap-3";

export function Jump({tab,id,children}:{tab:NavTabId;id?:string;children:ReactNode}) {
  return <button className={link} onClick={()=>go(tab,id)}>{children}<ArrowUpRight size={14}/></button>;
}

export function Endpoint({service:s}:{service:typeof services[number]}) {
  return <div className="flex items-start gap-2 rounded-lg bg-slate-100 p-3 dark:bg-slate-950">
    <MethodBadge method={s.method}/><code className="break-all text-sm">{s.host}{s.path}</code>
  </div>;
}

export function Numbers({values}:{values:[string,ReactNode][]}) {
  return <dl className="grid grid-cols-2 gap-4 sm:grid-cols-3">
    {values.map(([key,value])=><div key={key}><dt className={muted}>{key}</dt>
      <dd className="mt-1 break-words text-lg font-semibold tabular-nums">{value}</dd></div>)}
  </dl>;
}

export function History({state,target}:{state:DemoState;target:string}) {
  const list=state.log.filter(entry=>entry.target===target);
  return list.length>0 && <section className="space-y-2 border-t border-slate-200 pt-4 dark:border-slate-800">
    <h3 className={muted}>本次演示操作 · 最近在前</h3>
    {list.map(({message},i)=><p key={i} className="break-words text-sm">演示访客 · {message}</p>)}
  </section>;
}

export type Item={id:string;name:string;summary:string;status:string;search?:string;detail:ReactNode};

export function Explorer({items,id,toolbar,empty="暂无记录",children}:{
  items:Item[];id:string;toolbar?:ReactNode;empty?:string;children?:ReactNode;
}) {
  const [selected,pick]=useState(id);
  const [query,search]=useState("");
  const filtered=items.filter(r=>[r.name,r.summary,r.status,r.search].join(" ").toLowerCase().includes(query.trim().toLowerCase()));
  const current=filtered.find(r=>r.id===selected)??filtered[0];
  const list=useRef<HTMLDivElement>(null);
  useEffect(()=>{
    const el=list.current;
    const chosen=el?.querySelector<HTMLButtonElement>("button[aria-pressed=true]");
    if(el && chosen && el.scrollWidth>el.clientWidth) {
      el.scrollLeft+=chosen.getBoundingClientRect().left-el.getBoundingClientRect().left;
    }
  },[current?.id]);
  return <section className="min-h-0 space-y-4 pb-4 text-sm leading-6 lg:overflow-y-auto">
    {children}
    <div className={actions}>
      <Input type="search" aria-label="搜索当前列表" placeholder="搜索当前列表" leftIcon={<Search size={16}/>}
        containerClassName="min-w-0 grow sm:max-w-sm" value={query} onChange={e=>search(e.target.value)}/>
      <span className={muted} aria-live="polite">共 {filtered.length} 条</span>
      {toolbar}
    </div>
    {!current?<div role="status" className={panel+" p-8 text-center"}>
      {query.trim()?<>没有匹配项　<button className={link} onClick={()=>search("")}>清空搜索</button></>:empty}
    </div>:<div className="grid min-w-0 items-start gap-4 lg:grid-cols-[minmax(17rem,1fr)_minmax(0,2.4fr)]">
      <div ref={list} aria-label="记录列表" className="flex min-w-0 snap-x gap-2 overflow-x-auto pb-1 lg:grid lg:overflow-visible">
        {filtered.map(row=><button key={row.id} aria-pressed={row.id===current.id} onClick={()=>pick(row.id)}
          className={panel+active+" w-64 shrink-0 snap-start space-y-2 p-4 text-left transition-colors hover:border-cyan-500 lg:w-full"}>
          <span className="flex items-center gap-2 text-xs font-medium"><i className="size-1.5 rounded-full bg-current"/>{row.status}</span>
          <strong className="block break-words text-base font-semibold">{row.name}</strong>
          <span className={muted+" block break-all"}>{row.summary}</span>
        </button>)}
      </div>
      <article key={current.id} className={panel+" space-y-5 p-4 sm:p-6"}>
        <header className="flex flex-wrap items-start justify-between gap-2">
          <h2 className="break-words text-lg font-semibold tracking-tight">{current.name}</h2>
          <span className="rounded-md bg-cyan-500/10 px-2 py-1 text-xs font-medium text-cyan-800 dark:text-cyan-300">{current.status}</span>
        </header>
        {current.detail}
      </article>
    </div>}
  </section>;
}
