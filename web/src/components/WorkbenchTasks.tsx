import React from "react";
import { ArrowRight, CheckCircle2, ChevronRight } from "lucide-react";
import { stages } from "@/lib/incident-workflow";
import type { NavTabId } from "@/lib/ui-types";

type Task = {
  id:string; businessName:string; importance:string; stage:string; assignee:string|null;
  openedAt:string; endedAt:string|null; title:string; severity:string; uncertain:boolean;
};
export type Brief = {
  categories?:import("@/lib/risk-review").CategoryCounts;
  attackHours?:{at:number;attempts:number;blocked:number;impacts:number}[];
  reviewCount?:number;pendingTotal?:number; outsideExternal?:number;
  risks?:number; urgent?:number; pendingExternal?:number;
  confirmed?:number; tasks:Task[]; total:number; unlinked:number; newApis:number; attacks:number; blocked:number; impacts:number;
};
const levels:Record<string,string>={critical:"严重",high:"高危",medium:"中危",low:"低危"};
const muted="text-xs text-slate-500 dark:text-slate-400";
const link="inline-flex items-center gap-1 text-xs font-medium text-cyan-700 hover:underline dark:text-cyan-300";

function elapsed(task:Task) {
  const minutes=Math.max(0,Math.floor((Date.now()-Date.parse(task.openedAt))/60000));
  if (minutes<1) return "不到 1 分钟";
  if (minutes<60) return minutes+" 分钟";
  return minutes<1440 ? Math.floor(minutes/60)+" 小时" : Math.floor(minutes/1440)+" 天";
}

export function WorkbenchTasks({data,open,go}:{data:Brief;open:(id:string)=>void;go:(tab:NavTabId, priority?:boolean)=>void}) {
  const live=data.tasks.some(task=>!task.endedAt);
  return <section aria-label="优先处理" className="overflow-hidden rounded-xl border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900">
    <div className="flex items-center justify-between gap-3 px-4 py-3.5 sm:px-5">
      {data.total ? <h2 className="font-semibold">{live?"优先处理":"待跟进"} <span className={muted+" ml-1 font-normal"}>{data.total} 件未结案</span></h2> :
        <h2 className="flex items-center gap-2 font-medium"><CheckCircle2 size={17} className="text-teal-600 dark:text-teal-400"/>暂无未结业务事件</h2>}
      {data.pendingTotal!==undefined&&<span className={muted}>去重待办 {data.pendingTotal} 项</span>}
      <button className={link} onClick={()=>go("incidents")}>全部事件<ArrowRight size={14}/></button>
    </div>
    {data.confirmed!==undefined && <div className="flex flex-wrap gap-x-6 gap-y-2 border-t border-slate-100 px-4 py-3 text-sm dark:border-slate-800 sm:px-5">
      <button className={link} onClick={()=>go("facts",true)}>已确认漏洞 · 待修复 {data.confirmed} 条<ChevronRight size={14}/></button>
      {!!data.pendingExternal&&<button className={link} onClick={()=>go("external-alerts")}>第三方告警 · 待核对 {data.pendingExternal} 组<ChevronRight size={14}/></button>}
      <button className={link} onClick={()=>go("attack-events",true)}>已证实影响的攻击 · 近 24 小时 {data.impacts} 条<ChevronRight size={14}/></button>
    </div>}
    {data.tasks.map(task=>{
      const tone=task.endedAt ? muted : task.severity==="critical" ? "text-rose-700 dark:text-rose-300"
        : task.severity==="high" ? "text-amber-700 dark:text-amber-300" : "text-slate-600 dark:text-slate-300";
      return <button key={task.id} onClick={()=>open(task.id)}
        className="flex w-full items-center gap-3 border-t border-slate-100 px-4 py-3 text-left hover:bg-slate-50 sm:px-5 dark:border-slate-800 dark:hover:bg-slate-800/60">
        <span className="grid min-w-0 flex-1 grid-cols-[minmax(0,1fr)_auto] items-center gap-x-2 gap-y-1 md:gap-x-4 md:grid-cols-[minmax(0,1fr)_22%_21%_7rem]">
          <span className="col-span-2 flex min-w-0 items-center gap-2.5 md:col-span-1">
            <span className={"inline-flex shrink-0 items-center gap-1.5 text-xs font-medium "+tone}><span className="size-1.5 rounded-full bg-current"/>{levels[task.severity]}</span>
            <strong className="truncate font-medium" title={task.title}>{task.title}</strong>
          </span>
          <span className="truncate text-sm">{task.businessName} <span className={muted}>· {task.importance}</span></span>
          <span className={"max-w-32 truncate md:max-w-full "+muted}>{stages[task.stage]} · {task.assignee||"待分派"}</span>
          <span className={muted+" col-span-2 md:col-span-1 md:text-right"}>{task.endedAt?"信号已结束":task.uncertain?"信号待核实":"持续 "+elapsed(task)}</span>
        </span>
        <ChevronRight size={15} className="shrink-0 text-slate-400"/>
      </button>;
    })}
    {data.unlinked>0 && <button onClick={()=>go("alerts")} className="flex w-full items-center gap-2 border-t border-amber-500/20 bg-amber-500/5 px-4 py-3 text-left text-sm text-amber-800 sm:px-5 dark:text-amber-300">
      另有 {data.unlinked} 条进行中的告警尚未关联事件<ArrowRight size={15}/>
    </button>}
  </section>;
}

export function RecentChanges({data,go}:{data:Brief;go:(tab:NavTabId)=>void}) {
  return <div className={"flex flex-wrap items-center gap-x-5 gap-y-2 px-1 "+muted}>
    <h2 className="font-medium">近 24 小时</h2>
    <button className={link} onClick={()=>go("assets")}>新增 {data.newApis} 个 API<ChevronRight size={13}/></button>
    <button className={link+" flex-wrap text-left"} onClick={()=>go("attack-events")}>
      攻击记录 {data.attacks} 条 · 已拦截 {data.blocked} 条 · 已证实影响 {data.impacts} 条<ChevronRight size={13}/>
    </button>
    <button className={link+" sm:ml-auto"} onClick={()=>go("facts")}>进入风险研判<ArrowRight size={14}/></button>
  </div>;
}
