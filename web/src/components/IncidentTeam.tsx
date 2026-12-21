"use client";

import { useEffect, useState } from "react";
import { ChevronRight, Inbox, Mail, MailOpen } from "lucide-react";
import { actions, roles, roleLabel } from "@/lib/incident-workflow";
import { apiFetch, formatDateTime, type PaginationMeta } from "@/lib/ui-types";
import { Checkbox, Input } from "./ui/Input";
import { Pagination, PageViewport } from "./ui/Pagination";
import { Select } from "./ui/Select";

const panel="rounded-xl border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900";
const muted="text-xs leading-5 text-slate-500 dark:text-slate-400";
const primary="rounded-lg bg-cyan-700 px-4 py-2 text-white hover:bg-cyan-600 disabled:opacity-50";
const membersUrl="/api/v1/incidents/members";
type Member={username:string;email?:string|null;role:string;businessIds:string[];enabled:boolean;revision?:number};
type Team={pagination:PaginationMeta;mailEnabled:boolean;adminEmailSet:boolean;members:Member[];businesses:{id:string;name:string}[]};
const empty:Member={username:"",role:"ops",businessIds:[],enabled:true};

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
    {data && <div className="grid items-start gap-4 xl:grid-cols-2">
      <form key={draft.revision===undefined?"new":draft.username} className={panel+" space-y-4 p-5"} onSubmit={async e=>{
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
        <h2 className="font-semibold">{editing?"编辑成员":"新增成员"}</h2>
        <label className="block space-y-1">登录账号<Input required maxLength={64} autoComplete="off" disabled={editing}
          value={draft.username} onChange={e=>edit({...draft,username:e.target.value})}/></label>
        <label className="block space-y-1">{editing?"重设密码（留空保留原密码）":"初始密码"}
          <Input name="password" type="password" autoComplete="new-password" minLength={12} maxLength={256}
            placeholder="至少 12 位" required={!editing}/></label>
        <label className="block space-y-1">通知邮箱（可选）
          <Input type="email" autoComplete="off" value={draft.email??""} maxLength={254} placeholder="接收授权业务的事件通知"
            onChange={e=>edit({...draft,email:e.target.value})}/></label>
        <p className={muted}>{data.mailEnabled?"已配置 SMTP · "+(data.adminEmailSet?"管理员邮箱已设置":"管理员收件邮箱未设置"):"SMTP 未配置或参数不完整，当前只保留站内通知及已配置的群推送。"}</p>
        <Select ariaLabel="协作角色" value={draft.role} onChange={role=>edit({...draft,role})}
          options={Object.entries(roles).map(([value,label])=>({value,label}))}/>
        <p className={muted}>所有成员可查看授权业务的事件并参与处置。业务负责人可分派，安全和运维人员分别接收风险与运行告警。业务档案的负责人填写登录账号即可自动分派新事件。</p>
        <fieldset><legend>授权业务</legend>
          <div className="-mx-2 mt-2 grid max-h-52 gap-1 overflow-auto sm:grid-cols-2">
            {!data.businesses.length && <span className={muted}>请先添加业务</span>}
            {data.businesses.map(b=><label key={b.id} className="flex cursor-pointer items-center gap-2 break-all rounded-lg px-2 py-1.5 hover:bg-slate-100 dark:hover:bg-slate-800/70">
              <Checkbox checked={draft.businessIds.includes(b.id)} onChange={e=>edit({...draft,businessIds:e.target.checked?
                [...draft.businessIds,b.id]:draft.businessIds.filter(id=>id!==b.id)})}/>{b.name}</label>)}
          </div>
        </fieldset>
        <label className="flex cursor-pointer items-center gap-2"><Checkbox checked={draft.enabled}
          onChange={e=>edit({...draft,enabled:e.target.checked})}/>启用账号</label>
        <div className="flex items-center gap-4"><button className={primary} disabled={busy}>{editing?"保存变更":"创建账号"}</button>
          {editing && <button type="button" onClick={()=>{edit(empty);warn("");}}>取消</button>}</div>
        {editing && <p className={muted}>保存后成员需重新登录。收回权限前，请先转派该成员的未结事件。</p>}
      </form>
      <section className={panel+" divide-y divide-slate-200 dark:divide-slate-800"}>
        <h2 className="p-4 font-semibold">协作成员 · {data.pagination.total}</h2>
        <PageViewport compact {...data.pagination} className="divide-y divide-slate-200 dark:divide-slate-800">
          {data.members.map(m=><button key={m.username} className="flex w-full items-center justify-between gap-3 p-4 text-left hover:bg-slate-400/10"
          disabled={busy} onClick={()=>{edit({...m,businessIds:m.businessIds.filter(id=>data.businesses.some(b=>b.id===id))});warn("");}}>
          <span className="min-w-0 break-all">{m.username} · {roleLabel(m.role)}{!m.enabled && " · 已停用"}
            <span className={muted+" mt-1 block"}>{m.email && m.email+" · "}{data.businesses.filter(b=>m.businessIds.includes(b.id)).map(b=>b.name).join("、")||"无授权业务"}</span>
          </span><span className="shrink-0 text-cyan-600 dark:text-cyan-300">编辑</span>
        </button>)}
        </PageViewport>
        <Pagination label="协作成员分页" compact className="px-4" page={data.pagination.page} pageSize={size}
          total={data.pagination.total} onPageChange={turn} onPageSizeChange={n=>{resize(n);turn(1);}} />
      </section>
    </div>}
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
