"use client";

import { useEffect, useState } from "react";
import { ChevronRight, Inbox, Mail, MailOpen, Search, UsersRound } from "lucide-react";
import { actions, roles, roleLabel } from "@/lib/incident-workflow";
import { apiFetch, formatDateTime, type PaginationMeta } from "@/lib/ui-types";
import { Checkbox, Input } from "./ui/Input";
import { Pagination, PageViewport } from "./ui/Pagination";
import { Select } from "./ui/Select";

const panel="rounded-xl border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900";
const muted="text-xs leading-5 text-slate-500 dark:text-slate-400";
const primary="rounded-lg bg-cyan-700 px-4 py-2 text-white hover:bg-cyan-600 disabled:opacity-50";
const membersUrl="/api/v1/incidents/members";
type Member={displayName:string;accountType:"viewer"|"collaborator";allBusinesses:boolean;open?:number;mustChangePassword?:boolean;username:string;email?:string|null;role:string;businessIds:string[];enabled:boolean;revision?:number};
type Team={audit:{action:string;targetId:string;actor:string;createdAt:string}[];pagination:PaginationMeta;mailEnabled:boolean;adminEmailSet:boolean;members:Member[];businesses:{id:string;name:string}[]};
const empty:Member={displayName:"",accountType:"collaborator",allBusinesses:false,username:"",role:"ops",businessIds:[],enabled:true};

function auditLabel(key:string){
  const labels:Record<string,string>={"member.create":"创建账号","member.update":"修改账号","member.password":"修改密码","auth.login":"登录","access.denied":"拒绝操作"};
  return labels[key]??actions[key.replace(/^incidents[.]/,"")]??key;
}

const field="flex min-w-0 flex-col gap-1.5";
function BusinessChoices({businesses,selected,onChange}:{
  businesses:Team["businesses"];selected:string[];onChange:(ids:string[])=>void;
}) {
  const [query,search]=useState("");
  const term=query.trim().toLowerCase();
  const visible=businesses.filter(b=>b.name.toLowerCase().includes(term));
  return <fieldset className="min-w-0">
    <legend className="sr-only">授权业务</legend>
    <div className="flex flex-wrap items-center justify-between gap-2">
      <div className="flex items-center gap-2">
        <span className="font-medium">授权业务</span>
        <span className={muted} aria-live="polite">已选 {selected.length} / {businesses.length}</span>
      </div>
      {!!businesses.length && <Input type="search" aria-label="搜索业务名称" placeholder="搜索业务名称" size="sm"
        leftIcon={<Search size={14}/>} containerClassName="w-full sm:w-52" value={query} onChange={e=>search(e.target.value)}
        onKeyDown={e=>{if(e.key==="Enter") e.preventDefault();}}/>}
    </div>
    <div className="mt-2 grid max-h-56 grid-cols-[repeat(auto-fill,minmax(min(100%,11rem),1fr))] gap-1 overflow-y-auto rounded-lg border border-slate-200 p-2 dark:border-slate-800">
      {!visible.length && <p className={muted+" col-span-full p-2 text-center"}>{businesses.length?"没有匹配的业务":"请先添加业务"}</p>}
      {visible.map(b=>{
        const checked=selected.includes(b.id);
        return <label key={b.id} className={"flex min-w-0 cursor-pointer items-center gap-2 rounded-md px-2 py-1.5 [overflow-wrap:anywhere] "+
          (checked?"bg-cyan-50 text-cyan-800 dark:bg-cyan-950/50 dark:text-cyan-200":"hover:bg-slate-100 dark:hover:bg-slate-800/70")}>
          <Checkbox checked={checked} onChange={e=>onChange(e.target.checked?[...selected,b.id]:selected.filter(id=>id!==b.id))}/>
          <span>{b.name}</span>
        </label>;
      })}
    </div>
  </fieldset>;
}

export function IncidentMembers() {
  const [data,setData]=useState<Team>();
  const [page,turn]=useState(1);
  const [size,resize]=useState(10);
  const [draft,edit]=useState(empty);
  const [error,warn]=useState("");
  const [busy,save]=useState(false);
  const [refresh,reload]=useState(0);
  const editing=draft.revision!==undefined;
  useEffect(()=>{
    const c=new AbortController();
    apiFetch<Team>(membersUrl+"?page="+page+"&pageSize="+size,{signal:c.signal}).then(result=>{if (!c.signal.aborted) setData(result);}).catch(e=>{if(!c.signal.aborted) warn(e.message);});
    return ()=>c.abort();
  },[refresh,page,size]);
  return <div className="space-y-4 text-sm">
    {error && <p role="alert" className="text-rose-500">{error}</p>}
    {data && <div className="grid items-start gap-4 xl:grid-cols-[minmax(0,3fr)_minmax(0,2fr)]">
      <form key={draft.revision===undefined?"new":draft.username} className={panel+" min-w-0 space-y-4 p-4 sm:p-5"} onSubmit={async e=>{
        e.preventDefault();
        if (busy) return;
        const form=e.currentTarget;
        const password=new FormData(form).get("password");
        save(true);warn("");
        try {
          await apiFetch(membersUrl,{method:"POST",body:JSON.stringify({...draft,email:draft.email?.trim()||null,password:password||undefined})});
          form.reset();edit(empty);reload(n=>n+1);
        } catch(e) { warn(e instanceof Error?e.message:"保存失败"); }
        finally {save(false);}
      }}>
        <h2 className="font-semibold">{editing?"编辑账号":"新增账号"}</h2>
        <div className="grid items-end gap-x-4 gap-y-3 sm:grid-cols-2">
          <div className={field}>账号类型<Select<Member["accountType"]> ariaLabel="账号类型" value={draft.accountType}
            onChange={accountType=>edit({...draft,accountType,allBusinesses:false})}
            options={[{value:"collaborator",label:"事件协作员"},{value:"viewer",label:"只读用户"}]}/></div>
          <label className={field}>姓名<Input value={draft.displayName} maxLength={80}
            onChange={e=>edit({...draft,displayName:e.target.value})}/></label>
          <label className={field}>登录账号<Input required maxLength={64} autoComplete="off" disabled={editing}
            value={draft.username} onChange={e=>edit({...draft,username:e.target.value})}/></label>
          <label className={field}>{editing?"重设密码（留空保留原密码）":"初始密码"}
            <Input name="password" type="password" autoComplete="new-password" minLength={12} maxLength={256}
              placeholder="至少 12 位" required={!editing}/></label>
          <label className={field}>通知邮箱（可选）
            <Input type="email" autoComplete="off" value={draft.email??""} maxLength={254} placeholder="接收授权业务的事件通知"
              onChange={e=>edit({...draft,email:e.target.value})}/></label>
          <div className={field}>岗位<Select ariaLabel="岗位" value={draft.role} onChange={role=>edit({...draft,role})}
            options={Object.entries(roles).map(([value,label])=>({value,label}))}/></div>
        </div>
        <div className={muted+" space-y-1"}>
          <p>{data.mailEnabled?"已配置 SMTP · "+(data.adminEmailSet?"管理员邮箱已设置":"管理员收件邮箱未设置"):"SMTP 未配置或参数不完整，当前只保留站内通知及已配置的群推送。"}</p>
          <p>{draft.accountType==="viewer"?"仅可查询授权业务的脱敏数据，不能分派、处置、导出或修改配置。":
            "仅可查看授权业务内分派给本人的事件，可接手、记录进展和提交复核。岗位不扩大权限。"} 新建或重置密码后首次登录须改密。</p>
        </div>
        <div className="space-y-3 border-t border-slate-200 pt-4 dark:border-slate-800">
          {draft.accountType==="viewer" && <label className="flex cursor-pointer items-center gap-2">
            <Checkbox checked={draft.allBusinesses} onChange={e=>edit({...draft,allBusinesses:e.target.checked,businessIds:[]})}/>
            全部业务（包含以后新增的业务）</label>}
          {!draft.allBusinesses && <BusinessChoices key={refresh} businesses={data.businesses} selected={draft.businessIds}
            onChange={businessIds=>edit({...draft,businessIds})}/>}
        </div>
        <div className="flex flex-wrap items-center justify-between gap-3">
          <label className="flex cursor-pointer items-center gap-2"><Checkbox checked={draft.enabled}
            onChange={e=>edit({...draft,enabled:e.target.checked})}/>启用账号</label>
          <div className="flex items-center gap-4">
            {editing && <button type="button" onClick={()=>{edit(empty);warn("");}}>取消</button>}
            <button className={primary} disabled={busy}>{editing?"保存变更":"创建账号"}</button>
          </div>
        </div>
        {editing && <p className={muted}>保存后需重新登录。收回授权时，受影响的未结事件将退回管理员待分派队列。</p>}
      </form>
      <section className={panel+" min-w-0 divide-y divide-slate-200 dark:divide-slate-800"}>
        <h2 className="p-4 font-semibold">账号列表 · {data.pagination.total}</h2>
        <PageViewport compact {...data.pagination} className="divide-y divide-slate-200 dark:divide-slate-800">
          {!data.pagination.total && <div className="flex flex-col items-center gap-2 px-4 py-10 text-center">
            <UsersRound size={24} className="text-slate-400" aria-hidden/>
            <p className="font-medium">暂无账号</p>
            <p className={muted}>创建账号后，可在这里编辑账号和调整业务授权。</p>
          </div>}
          {data.members.map(m=><button key={m.username} className="flex w-full items-center justify-between gap-3 p-4 text-left hover:bg-slate-400/10"
          disabled={busy} onClick={()=>{edit({...m,businessIds:m.businessIds.filter(id=>data.businesses.some(b=>b.id===id))});warn("");}}>
          <span className="min-w-0 break-all">{m.displayName && m.displayName+" · "}{m.username} · {m.accountType==="viewer"?"只读用户":"事件协作员"} · {roleLabel(m.role)}{m.mustChangePassword && " · 待改密"}{!m.enabled && " · 已停用"}
            <span className={muted+" mt-1 block"}>{m.open??0} 条未结 · {m.email && m.email+" · "}{m.allBusinesses?"全部业务":data.businesses.filter(b=>m.businessIds.includes(b.id)).map(b=>b.name).join("、")||"无授权业务"}</span>
          </span><span className="shrink-0 text-cyan-600 dark:text-cyan-300">编辑</span>
        </button>)}
        </PageViewport>
        <Pagination label="账号分页" compact className="px-4" page={data.pagination.page} pageSize={size}
          total={data.pagination.total} onPageChange={turn} onPageSizeChange={n=>{resize(n);turn(1);}} />
      </section>
    </div>}
    {data && <details className={panel+" p-4"}><summary className="cursor-pointer font-medium">账号与分派审计 · 最近 30 条</summary>
      {data.audit.map((a,i)=><div key={i} className="mt-3 flex flex-wrap gap-3 break-all">
        <span className={muted}>{formatDateTime(a.createdAt)}</span>{a.actor} · {auditLabel(a.action)} · {a.targetId}</div>)}
      {!data.audit.length && <p className={muted+" mt-3"}>暂无记录</p>}</details>}
  </div>;
}

type Inbox={total:number;unread:number;rows:{id:string;incidentId:string;actor:string;at:string;action:string;read:boolean;incident:{businessName:string}}[]};
export function IncidentInbox({onOpen,onUnread}:{onOpen:(id:string)=>void;onUnread:(count:number)=>void}) {
  const [data,setData]=useState<Inbox>();
  const [busy,setBusy]=useState(false);
  const [page,turn]=useState(1);
  const [size,resize]=useState(10);
  const [error,warn]=useState("");
  const url="/api/v1/incidents/inbox";
  useEffect(()=>{
    if(busy) return;
    const c=new AbortController();
    const load=()=>apiFetch<Inbox>(url+"?page="+page+"&pageSize="+size,{signal:c.signal})
      .then(value=>{if(!c.signal.aborted){setData(value);onUnread(value.unread);warn("");}}).catch(e=>{if(!c.signal.aborted) warn(e.message);});
    void load();
    const timer=setInterval(load,30000);
    return ()=>{c.abort();clearInterval(timer);};
  },[page,size,busy,onUnread]);
  const [readError,setReadError]=useState("");
  async function readAll(){
    setBusy(true);
    setReadError("");
    try {
      await apiFetch(url,{method:"POST",body:JSON.stringify({all:true})});
      setData(prev=>prev && {...prev,unread:0,rows:prev.rows.map(row=>({...row,read:true}))});
      onUnread(0);
    } catch(e) {setReadError(e instanceof Error?e.message:"无法更新通知");}
    finally {setBusy(false);}
  }
  return <section className={panel+" divide-y divide-slate-200 text-sm dark:divide-slate-800"}>
    {error && <p className="p-4 text-rose-500" role="alert">{error}</p>}
    {readError && <p className="p-4 text-rose-500" role="alert">{readError}</p>}
    {data && <>
      <div className="relative isolate flex flex-wrap items-center gap-x-5 gap-y-3 overflow-hidden bg-[radial-gradient(ellipse_at_top_right,rgba(14,165,233,0.09),transparent_65%)] px-5 py-6 sm:px-7">
        <div className="flex-1">
          <h2 className="flex items-center gap-2 text-xs font-medium text-cyan-700 dark:text-cyan-400">
            <Inbox size={16}/>事件通知
          </h2>
          <p aria-live="polite" className="mt-2 text-2xl font-semibold tracking-tight">
            {data.total ? data.unread ? `${data.unread} 条未读通知` : "通知已全部读完" : "暂无通知"}
          </p>
          <p className={muted+" mt-2"}>{data.total ? `共 ${data.total} 条 · 已读 ${data.total-data.unread} 条` : "事件分派、协作进展和恢复提醒会显示在这里。"}</p>
        </div>
        {data.unread>0 && <button type="button" disabled={busy} onClick={readAll}
          className={primary+" relative z-10 flex items-center gap-2"} title="标记所有分页中的未读通知，仅对当前账号生效">
          <MailOpen size={16}/>{busy?"标记中…":"全部标为已读"}
        </button>}
        <div aria-hidden="true" className="pointer-events-none relative mr-10 hidden size-16 shrink-0 items-center justify-center rounded-full border border-cyan-500/40 bg-cyan-500/10 text-cyan-600 dark:text-cyan-400 sm:flex">
          {[112,166,228,300].map(size=><span key={size} style={{width:size,height:size}}
            className="absolute rounded-full border border-cyan-500/20"/>)}
          {data.unread ? <Mail size={26}/> : <MailOpen size={26}/>}
        </div>
      </div>
      <PageViewport page={page} pageSize={size} total={data.total} className="divide-y divide-slate-200 dark:divide-slate-800">
        {data.rows.map(r=><button key={r.id} className={"flex w-full items-center gap-3 p-4 text-left transition-colors hover:bg-slate-400/10 sm:px-7 "+(r.read?"text-slate-600 dark:text-slate-400":"bg-cyan-500/5 font-medium")} onClick={async()=>{
        try {
          if (!r.read) await apiFetch(url,{method:"POST",body:JSON.stringify({id:r.id})});
          onOpen(r.incidentId);
        } catch(e) {warn(e instanceof Error?e.message:"无法更新通知");}
      }}>
        <span className={"size-2 shrink-0 rounded-full "+(r.read?"bg-slate-400/30":"bg-cyan-500")} aria-label={r.read?"已读":"未读"}/>
        <span className="min-w-0 flex-1 break-all">{r.incident.businessName} · {actions[r.action]}
          <span className={muted+" mt-1 block"}>{r.actor} · {formatDateTime(r.at)}</span>
        </span><ChevronRight size={16}/>
      </button>)}
      </PageViewport>
      <Pagination page={page} total={data.total} pageSize={size} className="px-4" onPageChange={turn} onPageSizeChange={n=>{resize(n);turn(1);}}/>
    </>}
  </section>;
}
