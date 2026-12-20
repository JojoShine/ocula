"use client";

import { useEffect,useRef,useState } from "react";
import { Tags } from "lucide-react";
import type { MarkSpec } from "@/lib/traffic-marks";
import { trafficNames } from "@/lib/traffic-class";
import { apiFetch,formatDateTime as stamp } from "@/lib/ui-types";
import { Checkbox,Input } from "./ui/Input";
import { ConfirmDialog } from "./ui/ConfirmDialog";
import { Select } from "./ui/Select";
import { Pagination, PageViewport, usePageData } from "./ui/Pagination";

const scopes={service:"IP + 协议 + 端口",address:"单个或多个 IP",network:"网络地址段",domain:"关联域名",process:"进程名",session:"仅本窗口这条会话",
  caller:"来源 + 当前接口",source:"API 来源 IP / 网段",endpoint:"当前接口（全部来源）",prefix:"域名 + 路径前缀"};
const trust={known:"已知业务",watch:"持续关注",unknown:"归属待查"};
const url="/api/v1/observations/marks";
const small="text-xs leading-5 text-slate-500 dark:text-slate-400";
const btn="inline-flex items-center gap-1 rounded-lg border border-slate-300 px-3 py-2 text-xs hover:border-cyan-600 disabled:opacity-40 dark:border-slate-700";
const primary="rounded-lg bg-cyan-700 px-4 py-2 text-sm text-white disabled:opacity-50";
const err=(e:unknown)=>e instanceof Error?e.message:"操作失败";
const options=(o:Record<string,string>)=>Object.entries(o).map(([value,label])=>({value,label}));
type Rule={id:string;revision:number;agentId:string;spec:MarkSpec;enabled:boolean;startsAt:string;until:string|null};
type Ref={id:string;name:string};
type Data={businesses:Ref[];agents:Ref[];rows:Rule[];total:number};
type Target={agentId:string;session?:string;remote?:string;port?:number;protocol?:string;domain?:string|null;process?:string|null;
  ip?:string|null;sourceBasis?:string;endpointId?:string;host?:string;normalizedPath?:string;prefix?:string;category?:string};
type Props={target:Target;rule?:Rule;incident?:{id:string;lastAt:string};refresh:()=>void;label?:string};
const list=(s:string)=>Array.from(new Set(s.split(/[,，\n]/).map(v=>v.trim()).filter(Boolean)));

export function Labels({row}:{row:{mark?:MarkSpec;tags?:string[]}}){
  const m=row.mark;
  if(!m)return null;
  return <span className="inline-flex flex-wrap items-center gap-2 text-xs" title={m.note}>
    <b className="text-cyan-700 dark:text-cyan-300">{m.name}</b>
    {[m.service,trust[m.trust],...(row.tags??m.tags)].filter(Boolean).map((t,i)=><span key={i} className="rounded bg-slate-500/10 px-2 py-1">{t}</span>)}
  </span>;
}

export function MarkButton(props:Props){
  const [open,set]=useState(false);
  return <><button className={btn} onClick={()=>set(true)}><Tags size={14}/>{props.label??"标记"}</button>
    {open&&<Editor {...props} close={()=>set(false)}/>}</>;
}

function Editor({target:t,rule,incident,refresh,close}:Props&{close:()=>void}){
  const ref=useRef<HTMLDialogElement>(null);
  const m=rule?.spec;
  const trusted=t.ip&&["peer","proxy"].includes(t.sourceBasis??"");
  const [scope,select]=useState<string>(m?.scope??(t.endpointId?(trusted?"caller":"endpoint"):t.prefix?"prefix":t.remote?"service":"address"));
  function preset(k:string){
    if(k==="caller"||k==="source")return trusted?t.ip??"":"";
    if(k==="endpoint")return t.endpointId??"";
    if(k==="prefix")return t.prefix??t.normalizedPath??"";
    if(k==="domain")return t.domain??"";
    if(k==="process")return t.process??"";
    if(k==="session")return t.session??"";
    return k==="network"?"":t.remote??"";
  }
  const [values,change]=useState(m?.values.join(", ")??preset(scope));
  const [name,rename]=useState(m?.name??"");
  const [host,setHost]=useState(m?.host??t.host??"");
  const [service,setService]=useState(m?.service??"");
  const [port,setPort]=useState(String(m?.port??t.port??443));
  const [protocol,setProtocol]=useState<string>(m?.protocol??t.protocol??"TCP");
  const [category,classify]=useState<string>(m?.category??(t.category==="unknown"?"":t.category??""));
  const [businessId,bind]=useState(m?.businessId??"");
  const [agentId,node]=useState(t.agentId);
  const [tags,tag]=useState(m?.tags.join(", ")??"");
  const [level,rate]=useState<string>(m?.trust??"unknown");
  const [zone,area]=useState<string>(m?.zone??"auto");
  const [days,expire]=useState(rule?.until?(Date.parse(rule.until)-Date.now()>7*86400000?"30":"7"):"0");
  const [history,retro]=useState(rule?Date.parse(rule.startsAt)===0:true);
  const [note,write]=useState(m?.note??"");
  const [data,set]=useState<Data>();
  const [error,fail]=useState("");
  const [busy,wait]=useState(false);
  const [preview,show]=useState<{token:string;count:number;unit:string;key:string}>();
  const api=["endpoint","caller","source","prefix"].includes(scope);
  const address=["address","network"].includes(scope);
  const spec={scope,name,values:list(values),businessId:businessId||undefined,service:service||undefined,tags:list(tags),trust:level,
    zone:address?zone:"auto",note,...(api&&category&&{category}),...(scope==="prefix"&&{host}),
    ...(scope==="caller"&&{endpoint:t.endpointId??m?.endpoint}),...(scope==="service"&&{port:Number(port),protocol})};
  const edit={id:rule?.id,revision:rule?.revision??0,agentId,spec,days:Number(days),history:scope==="session"||history};
  const key=JSON.stringify(edit);
  const ready=preview&&preview.key===key;
  useEffect(()=>{
    const d=ref.current!;
    d.showModal();
    const c=new AbortController();
    apiFetch<Data>(url,{signal:c.signal}).then(set).catch(e=>{if(!c.signal.aborted)fail(err(e));});
    return ()=>{c.abort();d.close();};
  },[]);
  async function submit(){
    wait(true);fail("");
    try{
      if(incident){
        const result=await apiFetch<{id:string}>("/api/v1/observations/incident",{method:"POST",body:JSON.stringify({...incident,businessId,note})});
        close();refresh();window.location.hash="incident="+result.id;return;
      }
      if(!ready){
        const result=await apiFetch<{token:string;count:number;unit:string}>(url,{method:"POST",body:JSON.stringify({edit,action:"preview"})});
        show({...result,key});return;
      }
      await apiFetch(url,{method:"POST",body:JSON.stringify({edit,action:"save",token:preview.token})});
      close();refresh();
    }catch(e){fail(err(e));}finally{wait(false);}
  }
  const choices=options(scopes).filter(({value})=>rule?value===scope:
    value==="session"?!!t.session:value==="caller"?!!trusted&&!!t.endpointId:value==="endpoint"?!!t.endpointId:
    t.remote?!["source","prefix"].includes(value):t.host?["source","prefix"].includes(value):true);
  return <dialog ref={ref} aria-label={incident?"转为事件":"流量标记"} onCancel={e=>{e.preventDefault();if(!busy)close();}}
    className="m-auto max-h-[90dvh] w-[calc(100%-2rem)] max-w-xl space-y-4 overflow-auto whitespace-normal rounded-2xl border bg-white p-5 text-left font-sans text-sm text-slate-900 shadow-xl backdrop:bg-black/50 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100">
    <h3 className="text-base font-semibold">{incident?"确认线索并转为事件":rule?"编辑并启用规则":"标记流量"}</h3>
    <p className={small}>{incident?"将摘要和备注交给所选业务的事件处理人员，并按已配置渠道通知。请勿填写凭据或敏感原文。":
      "规则限所选节点。标记用途不加白。明确设为内网后，后续不再按公网目标判断，仍检查异常发送和周期性连接。"}</p>
    <div className="grid gap-3 sm:grid-cols-2">
      {!incident&&<>
        <Select ariaLabel="采集节点" disabled={!!t.agentId} value={agentId} onChange={node} placeholder="选择采集节点" options={(data?.agents??[]).map(a=>({value:a.id,label:a.name}))}/>
        <Select ariaLabel="匹配范围" value={scope} options={choices} onChange={k=>{select(k);change(preset(k));area("auto");}}/>
        {scope==="prefix"&&<Input aria-label="域名" value={host} onChange={e=>setHost(e.target.value)} placeholder="API 所在域名"/>}
        <Input containerClassName="sm:col-span-2" aria-label="匹配值" disabled={["session","endpoint"].includes(scope)} value={values}
          placeholder={scope==="network"?"如 10.0.0.0/16，多个用逗号分隔":"匹配值 · 多个用逗号分隔，最多 40 个"} onChange={e=>change(e.target.value)}/>
        {scope==="service"&&<><Select ariaLabel="协议" value={protocol} onChange={setProtocol} options={options({TCP:"TCP",UDP:"UDP"})}/>
          <Input aria-label="对端端口" value={port} onChange={e=>setPort(e.target.value)} type="number" min={1} max={65535}/></>}
        <Input aria-label="名称" value={name} maxLength={64} placeholder="标记名称（必填）" onChange={e=>rename(e.target.value)}/>
        <Input aria-label="服务" value={service} placeholder="服务类型，如统一认证" onChange={e=>setService(e.target.value)}/>
        {api&&<Select ariaLabel="用途" value={category} onChange={classify} options={options({"":"保留原分类",...trafficNames})}/>}
        {address&&<Select ariaLabel="网络区域" value={zone} onChange={area} options={options({auto:"沿用网络区域",internal:"标记为内网"})}/>}
        <Select ariaLabel="信任状态" value={level} onChange={rate} options={options(trust)}/>
        <Input aria-label="自定义标签" value={tags} placeholder="标签 · 逗号分隔，最多 8 个" onChange={e=>tag(e.target.value)}/>
        <Select ariaLabel="有效期" value={days} onChange={expire} options={options({"0":"长期有效","7":"7 天","30":"30 天"})}/>
      </>}
      <Select className="sm:col-span-2" ariaLabel="所属业务" value={businessId} onChange={bind}
        options={[{value:"",label:incident?"选择负责业务（必填）":"暂不关联业务"},...(data?.businesses??[]).map(b=>({value:b.id,label:b.name}))]}/>
      <Input containerClassName="sm:col-span-2" aria-label="依据" maxLength={240} placeholder="填写核实依据（必填）" value={note} onChange={e=>write(e.target.value)}/>
      {!incident&&scope!=="session"&&<label className="flex items-center gap-2 sm:col-span-2"><Checkbox checked={history} onChange={e=>retro(e.target.checked)}/>重评保留期内历史记录，保留原始判断</label>}
    </div>
    {!incident&&ready&&<p className={small}>当前匹配 {preview.count} 条{preview.unit}。{edit.history?"保存后更新展示，停用后恢复。":"仅对保存后新增的记录生效。"}{rule?"将替换原规则。":""}</p>}
    {error&&<p role="alert" className="text-rose-500">{error}</p>}
    <div className="flex justify-end gap-2"><button className={btn} disabled={busy} onClick={close}>取消</button>
      <button className={primary} disabled={busy||!data||!note.trim()||(incident?!businessId:!agentId||!name.trim()||!values.trim())} onClick={submit}>
        {incident?"确认转交并通知":ready?"保存并启用":"预览影响"}</button></div>
  </dialog>;
}

export function MarkRules({agent,revision,refresh,setAgents}:{setAgents:(agents:Ref[])=>void;agent:string;revision:number;refresh:()=>void}){
  const [page,turn]=useState(1);
  const [data,set,paging]=usePageData<Data>(page,agent,revision);
  const [error,fail]=useState("");
  const [remove,ask]=useState<Rule>();
  useEffect(()=>{
    const c=new AbortController();fail("");
    apiFetch<Data>(url+"?"+new URLSearchParams({agent,page:String(page)}),{signal:c.signal}).then(r=>{if(!c.signal.aborted){set(r);setAgents(r.agents);}}).catch(e=>{if(!c.signal.aborted){set(undefined);fail(err(e));}});
    return ()=>c.abort();
  },[agent,revision,page,setAgents]);
  async function update(r:Rule,action:string){
    try{await apiFetch(url,{method:"POST",body:JSON.stringify({id:r.id,revision:r.revision,action})});
      if(action==="remove"&&data?.rows.length===1&&page>1)turn(page-1);refresh();
    }catch(e){fail(err(e));}
  }
  return <div className="space-y-4">
    <MarkButton label="新建或批量标记" target={{agentId:agent}} refresh={refresh}/>
    {error&&<p role="alert" className="text-rose-500">{error}</p>}
    {data&&!data.total&&<p className={small}>暂无标记。可从流量分类、外联记录或网络会话直接添加。</p>}
    <PageViewport page={page} pageSize={12} total={data?.total??0} loading={paging} className="space-y-4">
      {data?.rows.map(r=><article className="space-y-3 rounded-xl border p-4 dark:border-slate-800" key={r.id}>
      <div className="flex flex-wrap items-center gap-3"><Labels row={{mark:r.spec}}/><b>{!r.enabled?"已停用":r.until&&Date.parse(r.until)<=Date.now()?"已到期":"生效中"}</b>
        {data.agents.find(a=>a.id===r.agentId)?.name} · {data.businesses.find(b=>b.id===r.spec.businessId)?.name??"未关联业务"}</div>
      <p className="break-all">{scopes[r.spec.scope]} · {r.spec.host} {r.spec.values.join(" · ")} {r.spec.protocol} {r.spec.port} {r.spec.category&&trafficNames[r.spec.category]} {r.spec.zone==="internal"&&"内网"}</p>
      <p className={small}>{r.spec.note} · {+new Date(r.startsAt)?stamp(r.startsAt)+" 起":"含历史"} · {r.until?stamp(r.until)+" 到期":"长期有效"}</p>
      <div className="flex flex-wrap gap-2">
        <MarkButton label="编辑" rule={r} target={{agentId:r.agentId}} refresh={refresh}/>
        <button className={btn} onClick={()=>update(r,r.enabled?"disable":"enable")}>{r.enabled?"停用":"启用"}</button>
        <button className={btn} onClick={()=>ask(r)}>移除</button>
      </div>
    </article>)}
    </PageViewport>
    {data&&data.total>12&&<Pagination page={page} total={data.total} pageSize={12} onPageChange={turn}/>}
    {remove&&<ConfirmDialog title="移除标记规则" target={remove.spec.name} description="原始数据与操作审计继续保留。" confirmLabel="移除" onDismiss={()=>ask(undefined)} onConfirm={()=>update(remove,"remove")}/>}
  </div>;
}
