"use client";

import {useEffect,useState} from "react";
import type {RouteAgent,RouteMap,ApiMemberInfo} from "@/lib/api-routing";
import {apiFetch,AUTH_TYPE_LABEL,formatRelativeTime,getDataTypeLabel} from "@/lib/ui-types";
import {Checkbox,Input} from "./ui/Input";
import {Select} from "./ui/Select";

const muted="text-xs leading-5 text-slate-500 dark:text-slate-400";
const action="rounded-lg border border-slate-300 px-3 py-2 text-xs font-medium hover:border-cyan-500 disabled:opacity-50 dark:border-slate-700";
type Data={agents:RouteAgent[];mapping:RouteMap|null};
export function ApiRouting({id,host,onSave,onClose}:{id:string;host:string;onSave:()=>void;onClose:()=>void}) {
  const [data,setData]=useState<Data>();
  const [entries,setEntries]=useState("");
  const [nodes,setNodes]=useState<RouteMap["nodes"]>([]);
  const [unknown,setUnknown]=useState(false);
  const [busy,setBusy]=useState(false);
  const [error,setError]=useState("");
  const url="/api/v1/assets/"+encodeURIComponent(id)+"/routing";
  function load(result:Data) {
    setData(result);
    setEntries(result.mapping?.entries.join(", ") ?? "http:80, https:443");
    setNodes(result.mapping?.nodes ?? []);
    setUnknown(result.mapping?.includeUnknown ?? false);
  }
  useEffect(()=>{
    const c=new AbortController();
    apiFetch<Data>(url,{signal:c.signal}).then(r=>{if(!c.signal.aborted) load(r);})
      .catch(e=>{if(!c.signal.aborted)setError(e.message)});
    return ()=>c.abort();
  },[url]);
  async function save(remove:boolean) {
    if(!data) return;
    setBusy(true);setError("");
    try {
      const result=await apiFetch<Pick<Data,"mapping">>(url,{method:"PUT",headers:{"Content-Type":"application/json"},
        body:JSON.stringify({revision:data.mapping?.revision??null,mapping:remove?null:{
          entries:entries.trim().toLowerCase().split(/[,，\s]+/),nodes,includeUnknown:unknown,
        }})});
      load({...data,...result});
      onSave();
    } catch(e) {setError(e instanceof Error?e.message:"保存失败");}
    finally {setBusy(false);}
  }
  return <section className="shrink-0 rounded-xl border border-slate-200 bg-white px-5 py-4 text-sm dark:border-slate-800 dark:bg-slate-900">
    <div className="flex flex-wrap items-center gap-2 font-medium">API 入口与节点映射
      <span className={"ml-3 "+muted}>{data?.mapping ? data.mapping.entries.join(" · ")+" → "+data.mapping.nodes.length+" 个后端" : data?"按观测端口分别展示":"读取中…"}</span>
      <button className={"ml-auto "+action} onClick={onClose}>收起映射</button>
    </div>
    {error && <p role="alert" className="mt-3 text-xs text-rose-500">{error}</p>}
    {data && <fieldset disabled={busy} className="mt-4 space-y-3">
      <p className={muted}>仅归并 {host} 下指定端口、相同方法和规范路径的 API。保留原始记录，不改变转发配置。</p>
      <label className="block text-xs">对外入口 · 用逗号分隔
        <Input aria-label="对外入口" value={entries} onChange={e=>setEntries(e.target.value)} placeholder="http:80, https:443"/>
      </label>
      {nodes.map((n,i)=><div key={i} className="flex flex-wrap items-center gap-2">
        <Select className="min-w-40 flex-1" ariaLabel={"后端节点 "+(i+1)} value={n.agentId}
          options={data.agents.map(a=>({value:a.id,label:a.name}))}
          onChange={value=>setNodes(nodes.map((v,j)=>j===i?{...v,agentId:value}:v))}/>
        <Input type="number" containerClassName="w-24" aria-label={"监听端口 "+(i+1)} min={1} max={65535} value={n.port||""}
          onChange={e=>setNodes(nodes.map((v,j)=>j===i?{...v,port:Number(e.target.value)}:v))}/>
        <button className={action} onClick={()=>setNodes(nodes.filter((_,j)=>j!==i))}>移除</button>
      </div>)}
      <button className={action} disabled={!data.agents.length||nodes.length>=32}
        onClick={()=>setNodes([...nodes,{agentId:(data.agents.find(a=>!nodes.some(n=>n.agentId===a.id))??data.agents[0]).id,port:80}])}>添加后端节点</button>
      <label className={"flex items-center gap-2 "+muted}><Checkbox checked={unknown} onChange={e=>setUnknown(e.target.checked)}/>未标端口时，仅归并访问记录全部来自上述节点的接口</label>
      <div className="flex gap-3">
        <button className="rounded-lg bg-cyan-700 px-4 py-2 text-xs font-semibold text-white disabled:opacity-50" disabled={!nodes.length||!entries.trim()} onClick={()=>void save(false)}>保存映射</button>
        {data.mapping && <button className={action} onClick={()=>void save(true)}>取消归并，恢复分端口展示</button>}
      </div>
    </fieldset>}
  </section>;
}

export function MemberDetails({members,entries}:{members:ApiMemberInfo[];entries:string[]}) {
  const differences=[
    new Set(members.map(m=>m.authType)).size>1 && "鉴权识别",
    new Set(members.map(m=>m.isShadow)).size>1 && "纳管状态",
    new Set(members.map(m=>m.fields.map(f=>JSON.stringify([f.direction,f.jsonPath,f.dataType])).sort().join("|"))).size>1 && "敏感字段",
  ].filter(Boolean);
  return <details className={"mt-3 rounded-lg bg-slate-50 px-3 py-2 dark:bg-slate-950 "+muted}>
    <summary className="cursor-pointer font-medium">观测明细 · {members.length} 条
      {!!differences.length && <span className="ml-3 text-amber-700 dark:text-amber-300">{differences.join("、")}存在差异，待核实</span>}
    </summary>
    {!!entries.length && <p className="mt-2">对外入口 · {entries.join(" / ")}</p>}
    {members.map(m=><div key={m.id} className="mt-2 space-y-1 border-t border-slate-200 pt-2 dark:border-slate-800">
      <div className="flex flex-wrap gap-x-4">
        <strong>{m.nodes.join("、") || (m.observedPort?"端口 "+m.observedPort:"来源待核实")}</strong>
        {!m.observedPort && <span>未标端口</span>}
        <span>{AUTH_TYPE_LABEL[m.authType]??m.authType}</span><span>{m.isShadow?"影子接口":"已纳管"}</span>
        <span>{m.hitCount} 次 · {formatRelativeTime(String(m.lastSeenAt))}</span>
      </div>
      {m.fields.map((f,i)=><div key={i} className="break-all font-mono">{f.direction} · {f.jsonPath} · {getDataTypeLabel(f.dataType)} × {f.hitCount}</div>)}
    </div>)}
  </details>;
}
