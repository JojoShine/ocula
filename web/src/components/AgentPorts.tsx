"use client";

import { useCallback,useEffect,useState } from "react";
import { apiFetch, type PaginationMeta } from "@/lib/ui-types";
import { DataTable } from "./ui/DataTable";
import { ConfirmButton } from "./ui/ConfirmDialog";
import { Pagination } from "./ui/Pagination";
import { Input } from "./ui/Input";

type Port={port:number;active:boolean;target?:boolean;candidate:boolean;businesses:string[]};
type Data={managed:boolean;enabled:boolean;online:boolean;running:boolean;auto:boolean;rows:Port[];pagination?:PaginationMeta;activeCount?:number;candidateCount?:number;hasPending?:boolean};
const pending=(r:Port)=>r.target!==undefined && r.active!==r.target;
const muted="text-xs leading-5 text-slate-500 dark:text-slate-400";

export function AgentPorts({id,name}:{id:string;name:string}){
  const [open,setOpen]=useState(false);
  const [data,setData]=useState<Data>();
  const [error,fail]=useState("");
  const [busy,setBusy]=useState(false);
  const [q,search]=useState("");
  const [appliedQ,setAppliedQ]=useState("");
  const [page,turn]=useState(1);
  const [size,resize]=useState(10);
  const url="/api/v1/agents/"+encodeURIComponent(id)+"/ports";
  useEffect(()=>{
    const t=setTimeout(()=>{setAppliedQ(q.trim());turn(1);},250);
    return ()=>clearTimeout(t);
  },[q]);
  const load=useCallback(async()=>{
    const qs=new URLSearchParams({page:String(page),pageSize:String(size),...(appliedQ?{q:appliedQ}:{})});
    try{setData(await apiFetch<Data>(url+"?"+qs.toString()));fail("");}
    catch(e){fail((e as Error).message);}
  },[url,page,size,appliedQ]);
  useEffect(()=>{if(open)void load();},[open,load]);
  useEffect(()=>{
    if(!open || !data?.running || !(data.hasPending ?? data.rows.some(r=>pending(r)&&(!r.target||r.candidate))))return;
    const t=setTimeout(load,6000);
    return ()=>clearTimeout(t);
  },[open,data,load]);
  async function change(port:number,enabled:boolean){
    setBusy(true);
    try{await apiFetch(url,{method:"PATCH",body:JSON.stringify({port,enabled})});await load();}
    catch(e){fail((e as Error).message);}
    finally{setBusy(false);}
  }
  const rows=data?.rows??[];
  const total=data?.pagination?.total??rows.length;
  const current=data?.pagination?.page??page;
  return <details className="rounded-xl border border-slate-200 p-4 dark:border-slate-800" onToggle={e=>setOpen(e.currentTarget.open)}>
    <summary className="cursor-pointer text-sm font-semibold">HTTP 端口管理 <span className={muted}>查看监听端口、关联业务及采集范围</span></summary>
    {open && <div className="mt-3 space-y-3">
      <div className="flex flex-wrap items-center gap-2">
        <span className={muted+" mr-auto"}>{!data?"正在读取…":!data.online?"节点离线，显示上次上报的数据":!data.enabled?"请先开启 HTTP 旁路采集并保存设置":!data.managed?"请使用支持端口管理的统一 Agent（0.5.7+），通过 HTTPS 上报心跳":!data.running?"旁路尚未就绪，请检查节点状态":
          (data.auto?"自动发现":"指定端口")+" · 采集中 "+(data.activeCount??rows.filter(r=>r.active).length)+" · 可选端口 "+(data.candidateCount??rows.filter(r=>r.candidate).length)}</span>
        <Input aria-label="查找端口或关联业务" className="max-w-48" value={q} placeholder="端口或关联业务" onChange={e=>search(e.target.value)}/>
        <button type="button" disabled={busy} className="rounded-lg border px-3 py-2 text-xs dark:border-slate-700" onClick={load}>刷新端口</button>
      </div>
      {error && <p role="alert" className="text-xs text-rose-500">{error}</p>}
      {data?.enabled && <>
        <p className={muted}>候选来自本机监听列表和 Agent 配置，可能包含非 HTTP 服务。仅选择已确认的明文 HTTP 后端。HTTPS 回源无法直接解析。开关影响该端口上的所有业务，随心跳生效。</p>
        <DataTable label="HTTP 端口管理" pagination={{page:current,pageSize:size,total}}
          header={<><th>端口</th><th>关联业务（反代映射）</th><th>采集状态</th><th className="text-right">操作</th></>}>
          {rows.map(r=>{
            const waiting=pending(r);
            const stop=r.active||!!r.target;
            const state=!data.online?"离线":!data.running?"已暂停":waiting?(r.target?(r.candidate?"等待开启":"等待监听"):"等待停止"):r.active?"采集中":"未采集";
            return <tr key={r.port}>
              <td className="font-mono">{r.port}</td><td>{r.businesses.join("、")||"—"}</td>
              <td className={waiting?"text-amber-600 dark:text-amber-400":data.running&&r.active?"text-emerald-600 dark:text-emerald-400":muted}>{state}</td>
              <td className="text-right"><ConfirmButton compact disabled={busy||!data.running||!data.managed||(!stop&&!r.candidate)||(waiting&&!r.target)}
                title={stop?"停止该端口的 HTTP 采集？":"开启该端口的 HTTP 采集？"} target={name+" · TCP "+r.port}
                description={(r.businesses.length?"关联业务包括 "+r.businesses.join("、")+"。":"")+(stop?"该端口的全部 HTTP 旁路采集将停止，保留映射、授权和历史记录。":"该端口上的所有明文 HTTP 流量将纳入分析，已有报文授权继续生效。")}
                confirmLabel={stop?"确认停止":"确认开启"} onConfirm={()=>change(r.port,!stop)}>{stop?"停止采集":"开启采集"}</ConfirmButton></td>
            </tr>;
          })}
          {!rows.length && <tr><td className={muted} colSpan={4}>暂无符合条件的端口</td></tr>}
        </DataTable>
        <Pagination label="HTTP 端口分页" compact page={current} pageSize={size} total={total} onPageChange={turn} onPageSizeChange={v=>{resize(v);turn(1);}}/>
      </>}
    </div>}
  </details>;
}
