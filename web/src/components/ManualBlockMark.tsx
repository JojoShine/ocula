"use client";

import {useEffect,useRef,useState} from "react";
import {createPortal} from "react-dom";
import {apiFetch,formatDateTime} from "@/lib/ui-types";
import {refreshGuardSites,type GuardMark} from "./useGuardSites";

type RecordRow={id:string;actor:string;createdAt:string;detailJson:{blocked:boolean;previous:boolean|null;note:string}};
const label=(value:boolean|null)=>value===null?"未标记":value?"已封禁":"未封禁";
const url="/api/v1/ip-guard";

export function ManualBlockMark({host,ip,mark}:{host:string;ip:string;mark?:GuardMark}){
  const [open,show]=useState(false);
  return <>
    <button type="button" className="rounded-md px-2 py-1 text-xs text-cyan-700 hover:underline dark:text-cyan-300"
      aria-label={"手动标记 "+ip} onKeyDown={e=>e.stopPropagation()} onClick={e=>{e.stopPropagation();show(true)}}>
      {mark?"手动 · "+label(mark.blocked)+" · 查看记录":"手动标记封禁状态"}
    </button>
    {open&&createPortal(<MarkDialog host={host} ip={ip} close={()=>show(false)}/>,document.body)}
  </>;
}

function MarkDialog({host,ip,close}:{host:string;ip:string;close:()=>void}){
  const ref=useRef<HTMLDialogElement>(null);
  const [history,load]=useState<RecordRow[]>();
  const [blocked,choose]=useState<boolean|null>(null);
  const [note,write]=useState("");
  const [busy,lock]=useState(false);
  const [error,fail]=useState("");
  useEffect(()=>{
    const dialog=ref.current!;
    dialog.showModal();
    const controller=new AbortController();
    apiFetch<{history:RecordRow[]}>(url+"?"+new URLSearchParams({host,historyIp:ip}),{signal:controller.signal,cache:"no-store"})
      .then(res=>{load(res.history);choose(res.history[0]?.detailJson.blocked??null)})
      .catch(e=>{if(!controller.signal.aborted)fail(e.message)});
    return ()=>{controller.abort();dialog.close()};
  },[host,ip]);
  const last=history?.[0];
  const disabled=busy||!history||blocked===null||blocked===last?.detailJson.blocked;
  async function save(){
    if(disabled)return;
    lock(true);
    try{
      await apiFetch(url,{method:"POST",body:JSON.stringify({action:"mark",host,ip,blocked,note:note.trim(),previousId:last?.id??null})});
      void refreshGuardSites(true);
      close();
    }catch(e){fail(e instanceof Error?e.message:"保存失败");lock(false)}
  }
  return <dialog ref={ref} aria-label="手动标记封禁状态" onCancel={e=>{e.preventDefault();if(!busy)close()}}
    onClick={e=>e.stopPropagation()} onKeyDown={e=>e.stopPropagation()}
    className="m-auto max-h-[90dvh] w-[calc(100%-2rem)] max-w-md space-y-4 overflow-y-auto rounded-xl bg-white p-5 text-sm text-slate-900 shadow-xl backdrop:bg-black/60 dark:bg-slate-900 dark:text-slate-100">
    <h2 className="font-semibold">手动标记封禁状态</h2>
    <p className="break-all rounded-lg bg-slate-100 p-3 dark:bg-slate-800"><strong className="font-mono">{ip}</strong> → {host}</p>
    <p className="text-xs leading-5">仅记录该站点和来源 IP 的处置结果，不会下发封禁或解封指令。</p>
    <div className="grid grid-cols-2 gap-2">{[true,false].map(value=>
      <button key={String(value)} type="button" disabled={busy||!history} aria-pressed={value===blocked}
        className="rounded-lg border border-slate-300 py-2 aria-pressed:border-cyan-500 aria-pressed:bg-cyan-50 dark:border-slate-700 dark:aria-pressed:border-cyan-400 dark:aria-pressed:bg-cyan-950"
        onClick={()=>choose(value)}>{label(value)}</button>)}</div>
    <label className="block">备注（选填）
      <input maxLength={240} placeholder="可填写执行机器、操作原因" value={note} disabled={busy} onChange={e=>write(e.target.value)}
        className="mt-1 w-full rounded-lg border border-slate-300 bg-white px-3 py-2 dark:border-slate-700 dark:bg-slate-950"/>
    </label>
    {error&&<p role="alert" className="text-rose-500">{error}</p>}
    <div className="flex justify-end gap-3">
      <button type="button" disabled={busy} className="rounded-lg border px-4 py-2" onClick={close}>取消</button>
      <button type="button" disabled={disabled} onClick={save} className="rounded-lg bg-cyan-700 px-4 py-2 text-white disabled:opacity-40">保存标记</button>
    </div>
    <section className="border-t border-slate-200 pt-3 dark:border-slate-700">
      <h3 className="font-medium">操作记录 · 最近 20 条</h3>
      {!history?.length&&<p className="pt-2 text-xs">{history?"尚未标记":error?"无法读取记录":"正在读取…"}</p>}
      <div className="max-h-44 divide-y divide-slate-200 overflow-y-auto dark:divide-slate-700">{history?.map(h=>
        <div key={h.id} className="space-y-1 break-words py-2 text-xs">
          <p>{label(h.detailJson.previous)} → {label(h.detailJson.blocked)} · {h.actor} · {formatDateTime(h.createdAt)}</p>
          {h.detailJson.note&&<p>{h.detailJson.note}</p>}
        </div>)}</div>
    </section>
  </dialog>;
}
