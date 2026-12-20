"use client";

import dynamic from "next/dynamic";
import { useRef, useState } from "react";
import { ChartNoAxesColumn, X } from "lucide-react";
import type { OverviewTabProps } from "./OverviewTab";

const Overview = dynamic(() => import("./OverviewTab").then(m => m.OverviewTab), {
  loading: () => <p role="status" className="p-5 text-sm">正在加载风险统计…</p>,
});

export function RiskStatistics({sample,onNavigateTab}: Pick<OverviewTabProps,"sample"|"onNavigateTab">) {
  const dialog=useRef<HTMLDialogElement>(null);
  const [open,setOpen]=useState(false);
  return <>
    <button type="button" aria-haspopup="dialog" onClick={()=>{setOpen(true);dialog.current?.showModal();}}
      className="inline-flex h-9 items-center gap-1.5 rounded-lg border border-slate-200 bg-white px-3 text-sm font-medium hover:border-cyan-500 dark:border-slate-700 dark:bg-slate-950">
      <ChartNoAxesColumn size={16}/>风险统计
    </button>
    <dialog ref={dialog} aria-label="风险统计" onClose={()=>setOpen(false)}
      onKeyDown={e=>{if(e.key==="Escape")e.stopPropagation();}}
      className="m-auto max-h-[90dvh] w-[calc(100%-2rem)] max-w-6xl overflow-auto rounded-2xl border border-slate-200 bg-slate-50 text-left text-slate-900 shadow-2xl backdrop:bg-slate-950/65 backdrop:backdrop-blur-sm dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100">
      <header className="sticky top-0 z-10 flex items-center justify-between border-b border-slate-200 bg-white px-4 py-2 dark:border-slate-800 dark:bg-slate-900">
        <h2 className="text-base font-semibold">风险统计 <span className="ml-2 text-xs font-normal text-slate-500 dark:text-slate-400">全部业务</span></h2>
        <button type="button" aria-label="关闭风险统计" className="rounded-lg p-2 hover:bg-slate-400/10" onClick={()=>dialog.current?.close()}><X size={17}/></button>
      </header>
      {open && <div className="p-3 sm:p-5"><Overview sample={sample} onNavigateTab={(tab,context)=>{
        dialog.current?.close();
        onNavigateTab?.(tab,context);
      }}/></div>}
    </dialog>
  </>;
}
