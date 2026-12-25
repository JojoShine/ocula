"use client";

import { useCallback, useEffect, useState } from "react";
import type { BusinessRule } from "@/lib/business";
import { apiFetch, type PaginationMeta } from "@/lib/ui-types";
import { Input } from "./ui/Input";
import { Pagination } from "./ui/Pagination";
import { Select } from "./ui/Select";
import { ConfirmButton,ConfirmDialog } from "./ui/ConfirmDialog";

type Metrics={hits:number;samples:number;checks:number};
type Data={
  direct:Metrics;
  agents:{id:string;name:string;ports:number[];candidates:number[];pending:number[];running:boolean;
    allowed:boolean;version:string|null}[];
  routes:(Metrics & {id:string;agentId:string;host:string;port:number;publicPrefix:string;backendPrefix:string;
    active:boolean;pending:boolean;allowed:boolean;approved:boolean})[];
  pagination?:PaginationMeta;
};
function Evidence({stats}:{stats:Metrics}){
  return <div className="flex flex-wrap gap-x-4 gap-y-1 text-xs tabular-nums">
    <span>近 24 小时访问 {stats.hits} 次</span>
    <span className={stats.samples?"text-emerald-600 dark:text-emerald-400":muted}>{stats.samples?"有效报文 "+stats.samples+" 条":"暂无有效报文"}</span>
    <span className={muted}>{stats.checks?"密码检测 "+stats.checks+" 次":"暂无密码检测样本"}</span>
  </div>;
}
const url="/api/v1/businesses/proxy-routes";
const muted="text-xs text-slate-500 dark:text-slate-400";
const button="rounded-lg border border-slate-300 px-3 py-1.5 text-xs hover:border-cyan-500 disabled:opacity-50 dark:border-slate-700";
export function BusinessProxyRoutes({businessId,rules}:{businessId:string;rules:BusinessRule[]}){
  const [data,setData]=useState<Data>();
  const [error,setError]=useState("");
  const [busy,setBusy]=useState(false);
  const [open,setOpen]=useState(false);
  const [agentId,setAgent]=useState("");
  const [port,setPort]=useState("");
  const [confirm,setConfirm]=useState(false);
  const [entry,setEntry]=useState(0);
  const [backendPrefix,setBackend]=useState("");
  const [publicPrefix,setPublic]=useState("");
  const [page,setPage]=useState(1);
  const [pageSize,setPageSize]=useState(10);
  const entries=rules.filter(r=>r.host && r.path && !r.port);
  const rule=entries[entry];
  const agent=data?.agents.find(a=>a.id===agentId)??data?.agents[0];
  const options=agent?[...new Set([...agent.ports,...agent.candidates])].sort((a,b)=>a-b):[];
  const needsPort=!!port && !agent?.ports.includes(Number(port));
  const route={action:"create",agentId:agent?.id,host:rule?.host,port:Number(port),publicPrefix,backendPrefix};
  const load=useCallback(async()=>{
    setError("");
    const qs=new URLSearchParams({businessId,page:String(page),pageSize:String(pageSize)});
    try{setData(await apiFetch<Data>(url+"?"+qs.toString()));}
    catch(e){setError((e as Error).message);}
  },[businessId,page,pageSize]);
  useEffect(()=>{void load();},[load]);
  useEffect(()=>{
    if(!data?.routes.some(r=>r.pending && data.agents.some(a=>a.id===r.agentId && a.running && (a.ports.includes(r.port)||a.candidates.includes(r.port)))))return;
    const t=setTimeout(load,6000);
    return ()=>clearTimeout(t);
  },[data,load]);
  async function save(input:object){
    setBusy(true);
    try{
      await apiFetch(url,{method:"POST",body:JSON.stringify({...input,businessId})});
      setOpen(false);
      await load();
    }catch(e){setError((e as Error).message);}
    finally{setBusy(false);}
  }
  return <section className="space-y-3 border-t border-slate-200 pt-4 dark:border-slate-800">
    <div className="flex flex-wrap items-center gap-2">
      <h3 className="mr-auto font-semibold">反向代理路由映射</h3>
      <button className={button} disabled={busy} onClick={load}>刷新</button>
      <button className={button} disabled={busy||!agent||!entries.length} onClick={()=>{
        setOpen(!open);setEntry(0);setPublic(entries[0]?.path??"");setBackend("");setPort("");setError("");
      }}>{open?"取消":"新增映射"}</button>
    </div>
    <p className={muted}>代理改写路径时选择后端端口，可同时开启采集。保留原路径时无需映射。仅选择明文 HTTP 后端，HTTPS 回源无法直接解析。</p>
    <p className={muted}>仅影响新访问，保留后端路径。新增映射不会扩大报文授权。</p>
    {data && (!data.routes.length||data.direct.hits>0) && <div className="space-y-2 rounded-lg bg-slate-50 p-3 text-sm dark:bg-slate-950">
      <div>未经过映射的访问 <span className={muted}>· {data.agents.some(a=>a.allowed)?"已有节点授权业务报文":"未授权业务报文"}</span></div>
      <Evidence stats={data.direct}/>
    </div>}
    {!entries.length?<p className={muted}>请先配置含域名和路径、不限定端口的 API 规则。</p>:
      data && !agent && <p className={muted}>请先接入统一 Agent。</p>}
    {open && agent && rule && <form className="grid gap-3 rounded-lg bg-slate-50 p-3 text-sm dark:bg-slate-950 sm:grid-cols-2"
      onSubmit={e=>{e.preventDefault();if(needsPort)setConfirm(true);else void save(route);}}>
      <div>统一 Agent<Select value={agent.id} options={data!.agents.map(a=>({value:a.id,label:a.name+" · "+(a.version||"未知版本")}))}
        onChange={v=>{setAgent(v);setPort("");}}/></div>
      <div>业务规则<Select value={String(entry)} options={entries.map((r,i)=>({value:String(i),label:r.host!+r.path!}))}
        onChange={v=>{setEntry(Number(v));setPublic(entries[Number(v)].path!);}}/></div>
      <div>后端端口<Select ariaLabel="后端端口" value={port} options={options.map(p=>({value:String(p),label:p+" · "+(agent.pending.includes(p)?"等待心跳":agent.ports.includes(p)?"采集中":"未采集")}))} onChange={setPort}
        placeholder={options.length?"选择后端端口":"暂无候选端口"}/>
        {!agent.running && <p className={muted}>请确认节点在线并开启 HTTP 旁路采集。</p>}</div>
      <label>后端路径前缀<Input value={backendPrefix} placeholder="/api" required onChange={e=>setBackend(e.target.value)}/></label>
      <label>入口路径前缀<Input value={publicPrefix} required onChange={e=>setPublic(e.target.value)}/></label>
      <div className="flex items-end justify-end"><button className={button} disabled={!options.includes(Number(port))||!agent.running||agent.pending.includes(Number(port))||busy||!backendPrefix||!publicPrefix}>{needsPort?"开启采集并保存":"保存映射"}</button></div>
      <p className={muted+" break-all sm:col-span-2"}>示例 · 后端 :{port||"端口"}{backendPrefix==="/"?"":backendPrefix}/orders → 入口 {rule.host}{publicPrefix}/orders。后端填 / 将匹配该端口和域名的全部路径。</p>
    </form>}
    {confirm && agent && <ConfirmDialog title="同时开启端口采集？" target={agent.name+" · TCP "+port+" · "+rule.host+publicPrefix}
      description="将采集该端口上所有业务的明文 HTTP 流量，并创建当前路径映射。端口随心跳生效，映射报文仍需单独授权。"
      confirmLabel="开启采集并保存" onDismiss={()=>setConfirm(false)} onConfirm={()=>save({...route,enablePort:true})}/>}
    {error && <p role="alert" className="text-sm text-rose-500">{error}</p>}
    {data?.routes.map(r=>{
      const target=r.host+r.publicPrefix+" → :"+r.port+r.backendPrefix;
      return <div key={r.id} className="flex flex-wrap items-center gap-2 rounded-lg border border-slate-200 p-3 dark:border-slate-800">
        <div className="mr-auto min-w-0 space-y-1">
          <code className="break-all text-sm">{target}</code>
          <div className={muted+" my-2 flex flex-wrap gap-x-3 gap-y-1"}>
            <span>{data.agents.find(a=>a.id===r.agentId)?.name??"节点不可用"}</span>
            <span className={r.active&&!r.pending?"text-emerald-600 dark:text-emerald-400":"text-amber-600 dark:text-amber-400"}>
              {r.pending?"等待端口同步":r.active?"端口采集中 · 映射生效":"映射暂停，请核对节点、端口和规则"}</span>
            <span>{r.approved?"已授权映射报文":r.allowed?"仅映射路径 · 待授权报文":"请核对 Agent 的业务报文授权"}</span>
          </div>
          <Evidence stats={r}/>
        </div>
        {(r.allowed || r.approved) && <ConfirmButton compact disabled={busy||(!r.approved&&r.pending)} title={r.approved?"撤销映射报文授权？":"授权映射报文？"} target={target}
          description={r.approved?"停止通过本映射申请新报文，原业务授权保持不变。":"仅在此节点、域名、端口和后端路径范围内沿用当前业务的结构化报文策略。重新保存业务报文策略后需再次授权。"}
          confirmLabel={r.approved?"撤销授权":"确认授权"} onConfirm={()=>save({action:r.approved?"revoke":"approve",id:r.id})}>
          {r.approved?"撤销授权":"授权映射报文"}</ConfirmButton>}
        <ConfirmButton compact disabled={busy} title="移除路由映射？" target={target} description="后续访问将按采集路径处理。历史访问保持原样，端口采集开关不变。"
          confirmLabel="移除" onConfirm={()=>save({action:"remove",id:r.id})}>移除</ConfirmButton>
      </div>;
    })}
    {data?.pagination && data.pagination.total>0 && (
      <Pagination label="反向代理路由分页" compact page={data.pagination.page} pageSize={pageSize}
        pageSizeOptions={[10,20,50]} total={data.pagination.total}
        onPageChange={setPage} onPageSizeChange={n=>{setPageSize(n);setPage(1);}}/>
    )}
  </section>;
}
