"use client";

import { useEffect,useState,type FormEvent } from "react";
import { ArrowLeft,ChevronRight,KeyRound,RefreshCw } from "lucide-react";
import { apiFetch,formatDateTime,SEVERITY_LABEL,FACT_STATUS_LABEL,type NavTabId } from "@/lib/ui-types";
import { actions,stages } from "@/lib/incident-workflow";
import { Input,Textarea } from "./ui/Input";
import { Select } from "./ui/Select";
import { Pagination } from "./ui/Pagination";

const panel="rounded-xl border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900";
const muted="text-xs leading-5 text-slate-500 dark:text-slate-400";
const button="inline-flex items-center justify-center gap-2 rounded-lg border border-slate-300 px-3 py-2 hover:border-cyan-500 disabled:opacity-50 dark:border-slate-700";
const primary="rounded-lg bg-cyan-700 px-4 py-2 font-medium text-white hover:bg-cyan-600 disabled:opacity-50";
type Ticket={id:string;revision:number;businessName:string;stage:string;lastSeenAt:string;title:string;severity?:string;count:number};
type Detail=Pick<Ticket,"id"|"revision"|"businessName"|"stage"|"lastSeenAt">&{
  allowed:string[];
  signals:{title:string;detail:string;lastSeenAt:string;endpoints:string[];severity:string;endedAt:string|null}[];
  activities:{at:string;actor:string;action:string;body:string}[];
};
type Report={businesses:{id:string;name:string}[];total:number;rows:{title:string;business:string;summary:string;at?:string}[];
  counts?:{stage:string;_count:number}[];trend?:{date:string;count:number}[]};
type Results=Detail|Report|{rows:Ticket[];total:number};
const failure=(e:unknown)=>e instanceof Error?e.message:"操作失败，请重试";

function Password({forced,done}:{forced:boolean;done:()=>void}){
  const [error,warn]=useState("");
  const [busy,wait]=useState(false);
  async function save(e:FormEvent<HTMLFormElement>){
    e.preventDefault();
    const form=new FormData(e.currentTarget),password=form.get("password");
    if(password!==form.get("repeat")){warn("两次输入的密码不一致");return;}
    wait(true);warn("");
    try{
      await apiFetch("/api/v1/auth/password",{method:"POST",body:JSON.stringify({current:form.get("current"),password})});
      window.location.reload();
    }catch(err){warn(failure(err));wait(false);}
  }
  return <form onSubmit={save} className={panel+" mx-auto mt-8 max-w-md space-y-4 p-6"}>
    <h2 className="text-lg font-semibold">{forced?"首次登录，请修改临时密码":"修改我的密码"}</h2>
    <p className={muted}>新密码至少 12 位。修改后所有会话失效，请重新登录。</p>
    {["current","password","repeat"].map((name,i)=><label className="block" key={name}>
      {i===0?forced?"临时密码":"当前密码":i===1?"新密码":"确认新密码"}
      <Input type="password" className="mt-1.5 block" name={name} autoComplete={i?"new-password":"current-password"}
        required minLength={i?12:1} maxLength={256}/></label>)}
    {error&&<p role="alert" className="text-rose-500">{error}</p>}
    <button className={primary} disabled={busy}>保存并重新登录</button>
    {!forced&&<button className="ml-3" type="button" onClick={done}>取消</button>}
  </form>;
}

function Incident({item,reload}:{item:Detail;reload:()=>void}){
  const [busy,wait]=useState(false);
  const [error,warn]=useState("");
  async function submit(e:FormEvent<HTMLFormElement>){
    e.preventDefault();
    const form=e.currentTarget,source=(e.nativeEvent as SubmitEvent).submitter;
    if(!(source instanceof HTMLButtonElement))return;
    wait(true);warn("");
    try{
      await apiFetch("/api/v1/incidents",{method:"POST",body:JSON.stringify({id:item.id,revision:item.revision,
        action:source.value,body:new FormData(form).get("body")??undefined})});
      form.reset();reload();
    }catch(err){warn(failure(err));if(err instanceof Error && "status" in err && [401,403,404,409].includes(Number(err.status)))reload();}
    finally{wait(false);}
  }
  return <>
    <div className={panel+" space-y-3 p-5"}>
      <div className="flex flex-wrap items-center gap-3"><h2 className="text-lg font-semibold">{item.businessName}</h2>
        <span className="text-cyan-700 dark:text-cyan-300">{stages[item.stage]}</span>
        <span className={muted}>最近命中 {formatDateTime(item.lastSeenAt)}</span></div>
      {item.signals.map((s,i)=><div key={i} className="space-y-1 break-all border-t border-slate-200 pt-3 dark:border-slate-800">
        <span className={muted}>{SEVERITY_LABEL[s.severity]??s.severity} · {s.endedAt?"信号已结束":"活跃"} · {formatDateTime(s.lastSeenAt)}</span>
        <h3 className="font-medium">{s.title}</h3><p>{s.detail}</p>
        {s.endpoints.map((path,j)=><p className="font-mono text-xs" key={j}>{path}</p>)}</div>)}
    </div>
    {!!item.allowed.length && <form onSubmit={submit} className={panel+" space-y-3 p-4"}>
      {item.allowed.includes("note")&&<Textarea name="body" required maxLength={1500} rows={3} aria-label="处置说明" placeholder="填写进展、修复结果或误报依据，请勿输入密码及个人信息"/>}
      <div className="flex flex-wrap gap-2">{item.allowed.map(action=><button key={action} value={action} disabled={busy}
        className={["claim","submitReview"].includes(action)?primary:button}>{action==="note"?"添加记录":actions[action]}</button>)}</div>
      {error&&<p role="alert" className="text-rose-500">{error}</p>}
    </form>}
    <section className={panel+" space-y-3 p-5"}><h3 className="font-semibold">处置记录</h3>
      {item.activities.map((a,i)=><div key={i}><p className={muted}>{formatDateTime(a.at)} · {a.actor} · {actions[a.action]??a.action}</p>
        {a.body&&<p className="whitespace-pre-wrap break-words">{a.body}</p>}</div>)}</section>
  </>;
}

function Summary({report}:{report:Report}){
  const counts=report.counts??[],days=report.trend??[];
  const max=Math.max(1,...days.map(d=>d.count));
  return <>
    <div className="grid grid-cols-2 gap-3 lg:grid-cols-5">{Object.entries(stages).map(([key,label])=>
      <div key={key} className={panel+" space-y-2 p-4"}><p className={muted}>{label}</p>
        <strong className="text-2xl">{counts.find(c=>c.stage===key)?._count??0}</strong></div>)}</div>
    <section className={panel+" p-5"}><h3 className="font-semibold">近七日新增事件</h3>
      <div className="mt-5 flex gap-2">{days.map(d=><div key={d.date} className="flex flex-1 flex-col items-center justify-end gap-2">
        <span>{d.count}</span><span style={{height:Math.max(1,d.count/max*128)}} className="w-2/3 max-w-16 rounded-t bg-cyan-600"/>
        <span className={muted}>{d.date}</span></div>)}</div>
    </section>
  </>;
}

function summaryLabel(value:string){
  return value.split(" · ").map(t=>SEVERITY_LABEL[t]??FACT_STATUS_LABEL[t]??t).join(" · ");
}

export default function MemberWorkspace({role,tab,initialId}:{role:string;tab:NavTabId;initialId?:string}){
  const [password,change]=useState(false);
  const [id,open]=useState(initialId??"");
  const [q,search]=useState("");
  const [business,choose]=useState("");
  const [status,filter]=useState("open");
  const [page,turn]=useState(1);
  const [size,resize]=useState(10);
  const [tick,refresh]=useState(0);
  const [error,warn]=useState("");
  const [response,set]=useState<{url:string;data:Results}>();
  const viewer=role==="viewer",events=tab==="incidents",overview=tab==="health";
  const params={q,page:String(page),pageSize:String(size)};
  const url=events?"/api/v1/incidents?"+new URLSearchParams(id?{id}:{...params,status}):
    "/api/v1/viewer?"+new URLSearchParams({...params,business,section:tab});
  const data=response?.url===url?response.data:undefined;
  const reload=()=>refresh(n=>n+1);
  useEffect(()=>{
    if(password||role==="reset"||(!viewer&&!events))return;
    const c=new AbortController();
    async function load(){
      try{
        const result=await apiFetch<Results>(url,{cache:"no-store",signal:c.signal});
        if(!c.signal.aborted){set({url,data:result});warn("");}
      }catch(e){if(!c.signal.aborted){set(undefined);warn(failure(e));}}
    }
    const start=setTimeout(load,q?250:0),timer=setInterval(load,events?30000:120000);
    window.addEventListener("focus",load);
    return ()=>{clearTimeout(start);clearInterval(timer);window.removeEventListener("focus",load);c.abort();};
  },[url,tick,password,role,viewer,events,q]);
  if(password||role==="reset")return <div className="p-4 text-sm"><Password forced={role==="reset"} done={()=>change(false)}/></div>;
  return <section className={"space-y-4 text-sm tabular-nums "+(overview?"p-5":"")}>
    <div className="flex flex-wrap items-center gap-3">
      {id&&events?<button className={button} onClick={()=>open("")}><ArrowLeft size={15}/>返回列表</button>:<>
        {overview&&<h1 className="text-lg font-semibold">授权业务概览</h1>}
        {events?<Select ariaLabel="事件状态" className="w-40" value={status} onChange={v=>{filter(v);turn(1);}}
          options={Object.entries({open:"未结案",...stages,all:"全部事件"}).map(([value,label])=>({value,label}))}/>:
          <Select ariaLabel="授权业务" className="w-52" value={business} onChange={v=>{choose(v);turn(1);}}
            options={[{value:"",label:"全部授权业务"},...(data&&"businesses" in data?data.businesses:[]).map(b=>({value:b.id,label:b.name}))]}/>}
        {!overview&&<Input className="sm:w-60" aria-label="搜索" placeholder={events||tab==="alerts"?"搜索业务名称":"搜索业务或关键字"} value={q}
          maxLength={100} onChange={e=>{search(e.target.value);turn(1);}}/>}
      </>}
      <button className={button+" ml-auto"} onClick={reload}><RefreshCw size={15}/>刷新</button>
      <button className={button} onClick={()=>change(true)}><KeyRound size={15}/>修改密码</button>
    </div>
    <p className={muted}>{viewer?"只读 · 仅展示授权业务的脱敏信息":"仅展示当前分派给我的事件。提交复核后，由管理员确认处置结果。"}
      {tab==="external-alerts"&&" 仅展示可通过风险记录确定业务归属的告警。"}</p>
    {error&&<p role="alert" className="text-rose-500">{error}</p>}
    {!error&&!data&&<p role="status">正在读取…</p>}
    {data&&("allowed" in data?<Incident item={data} reload={reload}/>:
      "businesses" in data&&overview?<Summary report={data}/>:<>
        <div className={panel+" divide-y divide-slate-200 dark:divide-slate-800"}>
          {"businesses" in data ? data.rows.map((r,i)=><div key={i} className="space-y-1 break-all p-4">
            <div className={muted}>{r.business}{r.at&&" · "+formatDateTime(r.at)}</div>
            <p className="font-medium">{r.title}</p><p>{summaryLabel(r.summary)}</p></div>):
            data.rows.map(r=><button key={r.id} onClick={()=>open(r.id)} className="flex w-full items-center justify-between gap-3 p-4 text-left hover:bg-slate-400/10">
              <span className="min-w-0 space-y-1 break-all"><span className="block text-cyan-700 dark:text-cyan-300">{stages[r.stage]} · {r.businessName}</span>
                <strong className="block">{r.title}</strong><span className={muted}>{r.count} 项信号 · 最近命中 {formatDateTime(r.lastSeenAt)}</span></span>
              <ChevronRight size={16}/></button>)}
          {!data.rows.length&&<p className="p-6 text-center">当前范围内暂无记录</p>}
        </div>
        <Pagination label="查询分页" page={page} pageSize={size} total={data.total} pageSizeOptions={[10,20,50]}
          onPageChange={turn} onPageSizeChange={n=>{resize(n);turn(1);}}/>
      </>)}
  </section>;
}
