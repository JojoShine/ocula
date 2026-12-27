"use client";

import {useEffect,useRef,useState} from "react";
import {apiFetch,formatDateTime} from "@/lib/ui-types";
import {useReadOnly} from "@/lib/read-only";
import {securityLabels,serviceLabels} from "@/lib/host-security";
import {Select} from "./ui/Select";

const labels={...serviceLabels,...securityLabels,sshFailures:"SSH 认证失败"};
type Entry={source:string;lines:string[];hit:number;routes:string[];ports?:number[];slot?:string;sampledAt?:string;expiresAt?:string};

export function LogEvidence({agentId,metrics}:{agentId:string;metrics:string[]}){
  const readOnly=useReadOnly();
  const [selected,select]=useState("");
  const [items,setItems]=useState<Entry[]>();
  const [error,setError]=useState("");
  const [busy,setBusy]=useState(false);
  const request=useRef<AbortController|null>(null);
  const metric=metrics.includes(selected)?selected:metrics[0];
  function close(){
    request.current?.abort();
    setItems(undefined);setError("");setBusy(false);
  }
  useEffect(()=>()=>request.current?.abort(),[]);
  async function load(){
    const controller=new AbortController();
    request.current=controller;
    setBusy(true);setError("");setItems(undefined);
    try{
      const result=await apiFetch<{items:Entry[]}>("/api/v1/agents/log-evidence",{
        method:"POST",body:JSON.stringify({agentId,metric}),signal:controller.signal,cache:"no-store"});
      if(!controller.signal.aborted)setItems(result.items);
    }catch(e){
      if(!controller.signal.aborted)setError(e instanceof Error?e.message:"读取失败");
    }finally{if(!controller.signal.aborted)setBusy(false);}
  }
  if(readOnly || !metric)return null;
  return <div className="min-w-0 space-y-2 border-t border-slate-200 pt-3 dark:border-slate-800">
    <div className="flex flex-wrap items-center gap-3">
      <Select ariaLabel="异常类型" className="w-52 max-w-full" value={metric}
        options={metrics.map(value=>({value,label:labels[value as keyof typeof labels]}))}
        onChange={value=>{if(value!==metric){close();select(value);}}}/>
      <button type="button" disabled={busy} onClick={load} className="font-medium text-cyan-700 hover:underline disabled:opacity-60 dark:text-cyan-400">
        {busy?"等待 Agent 回传（最多 45 秒）":"获取最新明文"}</button>
      {(busy||items)&&<button type="button" className="text-slate-500 hover:underline" onClick={close}>{busy?"取消":"隐藏明文"}</button>}
      <span className="text-xs text-slate-500 dark:text-slate-400">含敏感信息 · 查看留痕 · 离开前请隐藏明文</span>
    </div>
    {error&&<p role="alert" className="text-amber-600">{error}</p>}
    {items&&<p role="status" className="text-xs text-slate-500 dark:text-slate-400">
      {items.length?"显示最近匹配片段，最多 5 处。橙色为命中行，请核对日志时间。":"读取范围内没有匹配行，历史日志可能已轮转。"}
      {metric.startsWith("docker")?" 最多检查 64 个运行中容器，每个取末尾 200 行，超过 256 KiB 的响应跳过。":" 读取当前文件末尾 512 KiB，系统日志回退到 journald 时取近一小时最多 500 行。"} 不限于上方的 5 分钟。</p>}
    {items&&<LogLines items={items}/>}
  </div>;
}

function LogLines({items}:{items:Entry[]}){
  return <>{items.map((item,i)=><div key={i} className="space-y-1.5">
      <div className="break-all text-xs">{item.slot&&<span className="mr-2 font-medium text-cyan-700 dark:text-cyan-300">
          {item.slot==="first"?"首次":"最近"}采样 {formatDateTime(item.sampledAt)} · 保留至 {formatDateTime(item.expiresAt)}
        </span>}{item.source}
        {!!item.ports?.length && " · 映射端口 "+[...new Set(item.ports)].join("、")}
        {item.routes.length>0 && " · 关联业务候选 "+item.routes.join("、")}</div>
      <pre className="max-h-64 overflow-auto whitespace-pre-wrap break-all rounded-lg bg-slate-950 py-2 text-xs leading-5 text-slate-300">
        {item.lines.map((line,j)=><span key={j} className={"block min-h-5 px-3 "+(item.hit===j?"bg-amber-400/15 text-amber-300":"")}>{line}</span>)}
      </pre>
    </div>)}
  </>;
}

type Archive="service"|"security";
type ArchiveResult={
  options:{id:string;metric:string;openedAt:string;resolvedAt:string|null}[];
  records:{alertId:string;hits:number;distribution?:{total:number;at:string;rows:{ip:string;account:string;count:number;success:boolean}[]};items:(Entry & {slot:string;sampledAt:string;expiresAt:string})[]}[];
};

export function ArchivedLogs({agentId,archive,alertId}:{agentId:string;archive:Archive;alertId?:string}){
  const readOnly=useReadOnly();
  const [selected,select]=useState(alertId);
  const [data,setData]=useState<ArchiveResult>();
  const [error,fail]=useState("");
  const [hidden,hide]=useState(false);
  const [revision,refresh]=useState(0);
  useEffect(()=>{
    if(readOnly||hidden)return;
    const controller=new AbortController(),signal=controller.signal;
    apiFetch<ArchiveResult>("/api/v1/agents/log-evidence",{method:"POST",cache:"no-store",signal,
      body:JSON.stringify({agentId,archive,alertId:selected})})
      .then(r=>{if(!signal.aborted)setData(r);})
      .catch(e=>{if(!signal.aborted)fail(e instanceof Error?e.message:"读取失败");});
    return ()=>controller.abort();
  },[agentId,archive,selected,readOnly,hidden,revision]);
  if(readOnly)return null;
  const record=data?.records[0];
  const style="text-xs text-cyan-700 hover:underline dark:text-cyan-300";
  return <div className="min-w-0 space-y-2 border-t border-slate-200 pt-3 dark:border-slate-800">
    <div className="flex flex-wrap items-center gap-2 text-xs">
      <span className="font-medium">历史告警留证 · 近 24 小时</span>
      {!alertId&&!!data?.options.length&&<Select ariaLabel="告警留证" size="sm" className="w-80 max-w-full"
        options={data.options.map(o=>({value:o.id,label:(labels[o.metric as keyof typeof labels]??o.metric)+" · "+formatDateTime(o.openedAt)+(o.resolvedAt?" · 已恢复":" · 未恢复")}))}
        value={record?.alertId??""} onChange={v=>{if(v!==record?.alertId){setData(undefined);select(v);}}}/>}
      {error?<span role="alert" className="text-amber-600">{error}</span>:hidden?"已隐藏明文":!data?"正在读取…":
        record?<span>{record.hits?"累计留证 "+record.hits+" 次":"仅来源统计"} · 加密保留 24 小时 · 查看留痕</span>:
        <span className="text-slate-500">近 24 小时暂无可用片段</span>}
      {record&&<button type="button" className={style} onClick={()=>{setData(undefined);hide(true);}}>隐藏明文</button>}
      <button type="button" className={style} onClick={()=>{fail("");hide(false);setData(undefined);refresh(n=>n+1);}}>
        {hidden?"显示明文":"刷新留证"}</button>
    </div>
    {record?.distribution?<div className="space-y-1 text-xs">
      <p>采样于 {formatDateTime(record.distribution.at)} · 近 5 分钟已归属 {record.distribution.rows.reduce((n,r)=>n+r.count,0)} / {record.distribution.total} 次失败 · 最多 20 组</p>
      {record.distribution.rows.map(r=><p key={r.ip+" "+r.account} className="font-mono">{r.ip} · {r.account} · {r.count} 次{r.success&&" · 失败后有成功认证，需核实授权"}</p>)}
    </div>:record&&data?.options.find(o=>o.id===record.alertId)?.metric==="sshFailures"&&<p className="text-xs">仅有日志样本，无法还原各来源次数</p>}
    {record&&<LogLines items={record.items}/>}
  </div>;
}
