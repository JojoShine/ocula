"use client";

import {RequestPath} from "./RequestPath";
import { samePageScope } from "@/lib/pagination";
import { useEffect, useRef, useState } from "react";
import { ArrowLeft, ArrowRight, ChevronRight, History, RefreshCw } from "lucide-react";
import type { IncidentDetail, IncidentPage, IncidentRow } from "@/lib/incidents";
import { apiFetch, FACT_STATUS_LABEL, formatDateTime, SEVERITY_LABEL } from "@/lib/ui-types";
import { PendingExternal } from "./ExternalAlertsPanel";
import { IncidentDiagnosis } from "./IncidentDiagnosis";
import { changeKinds } from "@/lib/diagnosis";
import { actions, resolutions, roleLabel, stages } from "@/lib/incident-workflow";
import { Checkbox, Input, Textarea } from "./ui/Input";
import { Pagination, PageViewport } from "./ui/Pagination";
import { Select } from "./ui/Select";

const panel = "rounded-xl border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900";
const muted = "text-xs leading-5 text-slate-500 dark:text-slate-400";
const button = "inline-flex items-center gap-1.5 rounded-lg border border-slate-300 px-3 py-2 hover:border-cyan-500 dark:border-slate-700";
const link = "inline-flex items-center gap-1 text-cyan-700 hover:underline dark:text-cyan-300";
const kinds:Record<string,string> = {review:"统一研判",observation:"流量研判",traffic:"5xx 异常",risk:"接口风险",external:"第三方告警",gateway:"服务可用性",host:"主机告警",service:"服务监控"};
const levels:Record<string,string> = {critical:"严重",high:"高",medium:"中",low:"低"};
const statuses = {open:"未结案",unassigned:"待分派",review:"待复核",mine:"我负责的",active:"信号活跃",ended:"信号已结束",closed:"已结案",feedback:"误报反馈",all:"全部"};
type Props = {onAttempts?:()=>void;initialScope?:{id:string;name:string};initialId?:string;onFact?:(id:string)=>void};

function stageLabel(item:IncidentRow) {
  return item.stage==="closed" && !item.verifiedAt ? "已结案 · 未验证恢复" : stages[item.stage];
}

function State({item}:{item:IncidentRow}) {
  const color = item.endedAt?"bg-slate-500/10":item.uncertain?"bg-amber-500/10 text-amber-700 dark:text-amber-300":
    "bg-rose-500/10 text-rose-700 dark:text-rose-300";
  return <span className={"shrink-0 rounded-full px-2.5 py-1 text-xs "+color}>
    {item.endedAt?"信号已结束":item.uncertain?"信号待核实":"信号活跃"}
  </span>;
}

function Timeline({item,onFact,refresh}:{item:IncidentDetail;onFact:Props["onFact"];refresh:()=>void}) {
  const entries = [...item.diagnosis.changes.map(change=>({change,at:change.at})),...item.signals.flatMap(signal=>[
    {signal,at:signal.openedAt,end:false},
    ...(signal.endedAt?[{signal,at:signal.endedAt,end:true}]:[]),
  ])].sort((a,b)=>a.at.localeCompare(b.at));
  return <section className={panel+" p-4 sm:p-5"}>
    <h3 className="mb-4 font-semibold">事件时间线</h3>
    <ol className="ml-1.5 border-l border-slate-300 dark:border-slate-700">
      {entries.map(entry=>{
        if ("change" in entry) {
          const c=entry.change;
          return <li key={c.at+c.kind+c.version} className="relative space-y-1.5 pb-6 pl-5">
            <span className="absolute -left-1.5 top-1 size-3 rounded-full bg-indigo-400"/>
            <p className={muted+" break-all"}>{formatDateTime(c.at)} · {c.source}</p>
            <strong className="break-all">{changeKinds[c.kind as keyof typeof changeKinds]??c.kind} · {c.version}</strong>
            <p className="break-words">{c.summary}</p>
          </li>;
        }
        const {signal:s,at,end}=entry;
        return <li key={s.id+String(end)} className="relative space-y-1.5 pb-6 pl-5 last:pb-0">
        <span className={"absolute -left-1.5 top-1 h-3 w-3 rounded-full border-2 border-white dark:border-slate-900 "+(end?"bg-slate-400":"bg-cyan-500")}/>
        <div className={muted}>{formatDateTime(at)} · {kinds[s.kind]} · {end?"退出活跃列表":"发现异常"}</div>
        <h4 className="break-all font-semibold">{s.review?.title??s.title}</h4>
        {!end && <>
          {s.review && <p className="text-xs text-cyan-700 dark:text-cyan-300">
            最新研判 · {FACT_STATUS_LABEL[s.review.status]??s.review.status} · {SEVERITY_LABEL[s.review.severity]??s.review.severity}
            {s.review.reviewedAt && " · "+formatDateTime(s.review.reviewedAt)}
          </p>}
          {s.review?.reason && <p className="break-words leading-6">{s.review.reason}</p>}
          {s.review && (s.review.title!==s.title || s.review.severity!==s.severity) ?
            <details className={muted+" break-all"}>
              <summary className={link+" cursor-pointer"}>原始告警 · {SEVERITY_LABEL[s.severity]??s.severity}</summary>
              <p>{s.title}</p><p>{s.detail}</p>
            </details> : <p className="break-words leading-6">{s.detail}</p>}
          <p className={muted}>{s.kind==="traffic"?"失败次数峰值窗口截至":"证据更新于"} {formatDateTime(s.observedAt)}
            {s.lastSeenAt!==s.observedAt && " · 最近命中 "+formatDateTime(s.lastSeenAt)}
            {s.uncertain && " · 当前样本不足，无法确认恢复"}
          </p>
          {s.endpoints.length>0 && <details open={s.endpoints.length<=3}>
            <summary className={link+" cursor-pointer text-xs"}>{s.kind==="gateway"?"关联资源":"相关接口"} · {s.endpoints.length}</summary>
            <div className="mt-1 max-h-48 space-y-1 overflow-auto">
              {s.endpoints.map(path=><code key={path} className="block break-all text-xs">{path}</code>)}
            </div>
          </details>}
          {onFact&&(s.kind==="traffic"||s.kind==="risk")&&<RequestPath signal={s.id}/>}
          {onFact && (s.kind==="external"||s.kind==="gateway") && !s.endedAt && <PendingExternal group={s.sourceId} refresh={refresh}/>}
          {onFact && s.kind==="risk" && (s.review?.canOpen??!s.endedAt) && <button className={link} onClick={()=>onFact(s.sourceId)}>查看风险事实<ArrowRight size={14}/></button>}
        </>}
      </li>;})}
    </ol>
  </section>;
}

const deliveries:Record<string,string>={pending:"等待推送",retry:"等待重试",failed:"推送失败",sent:"已推送",skipped:"权限或邮箱已变更"};
function RiskProgress({item}:{item:IncidentRow}){
  const p=item.riskProgress;
  if(!p?.total)return null;
  return <p className="text-xs leading-5 text-cyan-700 dark:text-cyan-300">
    关联风险 {p.total} · 已处置 {p.resolved} · 待处理 {p.total-p.resolved-p.unknown-p.observing}
    {!!p.observing && " · 观察中 "+p.observing}
    {!!p.unknown && " · 历史或不可核对 "+p.unknown}
  </p>;
}

const choices=[{value:"",label:"继续跟踪"},...Object.entries(resolutions).map(([value,label])=>({value,label}))];

function Workflow({item,refresh}:{item:IncidentDetail;refresh:()=>void}) {
  const [busy,save]=useState(false);
  const [error,warn]=useState("");
  const [assignee,choose]=useState("");
  const [falsePositive,mark]=useState(false);
  const [closing,setClosing]=useState<string|null>(null);
  const [reason,setReason]=useState("");
  const [selected,setSelected]=useState<Record<string,string>>({});
  const eligible=item.signals.filter(s=>!s.endedAt&&s.review?.canOpen&&s.review.occurrenceCount!==undefined&&
    ["open","confirmed","reopened"].includes(s.review.status));
  const snapshot=JSON.stringify([item.revision,eligible.map(s=>[s.id,s.review?.status,s.review?.occurrenceCount])]);
  const decisions=eligible.filter(s=>selected[s.id]).map(s=>({signalId:s.id,status:s.review!.status,
    occurrenceCount:s.review!.occurrenceCount,resolution:selected[s.id]}));
  const can=(action:string)=>item.allowed.includes(action);
  const primary="rounded-lg bg-cyan-700 px-3 py-2 text-white hover:bg-cyan-600 disabled:opacity-50";
  async function submit(action:string,data:Record<string,unknown>={},form?:HTMLFormElement) {
    if (busy) return;
    warn("");save(true);
    try {
      await apiFetch("/api/v1/incidents",{method:"POST",body:JSON.stringify({id:item.id,revision:item.revision,action,...data})});
      form?.reset();choose("");setClosing(null);setReason("");refresh();
    } catch(e) {warn(e instanceof Error?e.message:"操作失败");}
    finally {save(false);}
  }
  return <section className={panel+" space-y-4 p-4 sm:p-5"}>
    <div className="flex flex-wrap items-center gap-3">
      <h3 className="font-semibold">协同处置</h3>
      <strong className="text-cyan-700 dark:text-cyan-300">{stageLabel(item)}</strong>
      <span className="break-all">{item.assignee||(item.closedAt?"":"待分派")}</span>
      {item.escalatedAt?<span className="text-amber-600 dark:text-amber-300">已超时升级</span>:
        item.dueAt && <span className={muted}>提醒时间 {formatDateTime(item.dueAt)}</span>}
      {item.closedAt && <span className={muted}>{formatDateTime(item.closedAt)} {item.falsePositive && " · 误报"}</span>}
      {can("manualClose") && closing===null && <button className={button+" ml-auto"} disabled={busy}
        onClick={()=>{warn("");setSelected({});setClosing(snapshot);}}>{eligible.length?"处置并结案":"手动结案"}</button>}
    </div>
    {item.closureHint && closing===null && <p className="rounded-lg bg-cyan-500/10 p-3 text-sm text-cyan-800 dark:text-cyan-200">
      所有信号均已结束，关联风险中有转为观察或判为误报的记录。请核对时间线中的最新研判，{can("manualClose")?"确认无需继续跟进后可手动结案。":"如无需继续跟进，可联系管理员手动结案。"}
    </p>}
    {can("manualClose") && closing!==null && <form className="space-y-3 rounded-lg bg-slate-400/10 p-3" onSubmit={e=>{
      e.preventDefault();
      if (closing===snapshot && reason.trim()) void submit("manualClose",{body:reason.trim(),...(decisions.length&&{decisions})});
    }}>
      {!!eligible.length && <>
        <div className="flex flex-wrap items-center gap-2">
          <strong>同步处置 {decisions.length} / {eligible.length} 项</strong>
          {eligible.length>1&&<Select ariaLabel="批量设置处置结论" size="sm" className="ml-auto w-44" disabled={busy||eligible.length>100}
            value="batch" placeholder="批量设置结论" options={choices}
            onChange={v=>setSelected(Object.fromEntries(eligible.map(s=>[s.id,v])))}/>}
        </div>
        <div className="max-h-80 divide-y divide-slate-400/20 overflow-auto">
          {eligible.map(s=><div key={s.id} className="flex flex-wrap items-center gap-3 py-2">
            <div className="min-w-0 flex-1 basis-48 break-all">
              <span className={muted}>{FACT_STATUS_LABEL[s.review!.status]} · {s.review!.code}</span>
              <p>{s.review!.title}</p>
            </div>
            <Select ariaLabel={"处置 "+s.review!.title} className="w-36" size="sm" options={choices}
              disabled={busy} value={selected[s.id]??""} onChange={v=>setSelected(prev=>({...prev,[s.id]:v}))}/>
          </div>)}
        </div>
        <p className={muted}>继续跟踪的风险仍需处理。误报将排除此风险，不新增白名单。已修复后再次命中会重新建单。</p>
        {decisions.length>100&&<p role="alert">一次最多同步 100 项，请减少选择。</p>}
      </>}
      <p className="font-medium">{item.endedAt?"信号已结束":"仍有未结束信号，结案后继续监测"} · {decisions.length?"同步所选结论，未验证业务恢复":"仅结束本次事件，不标记为已恢复"}</p>
      <p className={muted}>保留原告警和风险记录。持续中的同一信号不会重复建单，信号结束后再触发或风险重新打开时会重新进入未结列表。</p>
      <Textarea aria-label="结案原因" placeholder="填写结案原因，将记录操作人和时间。请勿填写敏感信息。" value={reason}
        onChange={e=>setReason(e.target.value)} rows={2} maxLength={1500} required disabled={busy}/>
      {closing!==snapshot && <p role="status">事件已更新，请取消并核对最新状态后再结案。</p>}
      <div className="flex flex-wrap gap-2">
        <button type="submit" className={primary} disabled={busy || !reason.trim() || closing!==snapshot || decisions.length>100}>{decisions.length?"同步处置并结案":"仅结束本次事件"}</button>
        <button type="button" className={button} disabled={busy} onClick={()=>{setClosing(null);setReason("");warn("");}}>取消</button>
      </div>
    </form>}
    {(can("claim") || can("assign")) && <div className="flex flex-wrap items-center gap-2">
      {can("claim") && <button className={primary} disabled={busy} onClick={()=>submit("claim")}>接手处置</button>}
      {can("assign") && <>
        <Select ariaLabel="处理人" className="w-52 max-w-full" placeholder="选择处理人" value={assignee} onChange={choose}
          options={item.members.filter(m=>m.username!==item.assignee).map(m=>({value:m.username,label:m.username+" · "+roleLabel(m.role)}))}/>
        <button className={button+" disabled:opacity-50"} disabled={busy||!assignee} onClick={()=>submit("assign",{assignee})}>分派</button>
      </>}
    </div>}
    {item.stage==="review" && <p className="rounded-lg bg-cyan-500/10 p-3">等待管理员复核。请核对提交说明与证据。{item.endedAt?"可开始恢复观察。":"仍有活跃信号，可退回补充或手动结案。"}</p>}
    {item.stage==="working" && !item.endedAt && <p className={muted}>仍有活跃信号。处理人可提交复核，信号结束后管理员可开始观察。</p>}
    {item.stage==="closed" && !item.verifiedAt && <p className={muted}>{item.recovery}{!item.endedAt && "。原信号仍在监测中。"}</p>}
    {item.watchAt && (item.stage!=="closed" || item.verifiedAt) && <div className="space-y-1 rounded-lg bg-slate-400/10 p-3">
      <p>{item.recovery||"等待验证"}{item.verifiedAt && " · 验证于 "+formatDateTime(item.verifiedAt)}</p>
      <p className={muted}>自 {formatDateTime(item.watchAt)} 起，按事件来源核验最近 10 分钟的错误率、主机与服务采样和风险处置结果。结案时再次检查。</p>
    </div>}
    {can("note") && <form className="space-y-2" onSubmit={e=>{
      e.preventDefault();
      const form=e.currentTarget;
      const submitter=(e.nativeEvent as SubmitEvent).submitter;
      void submit(submitter instanceof HTMLButtonElement?submitter.value:"note",{body:new FormData(form).get("body")},form);
    }}>
      <Textarea name="body" aria-label="处置记录" placeholder="记录排查进展、修复说明或重新处置的原因" rows={2} maxLength={1500} required/>
      <div className="flex flex-wrap gap-2">
        <button disabled={busy} value="note" className={button}>添加记录</button>
        {can("returnReview") && <button disabled={busy} value="returnReview" className={button}>退回补充</button>}
        {can("watch") && <button disabled={busy} value="watch" className={primary}>复核通过并开始观察</button>}
        {can("resume") && <button disabled={busy} value="resume" className={button}>重新处置</button>}
      </div>
    </form>}
    {can("close") && <form className="space-y-3 border-t border-slate-200 pt-4 dark:border-slate-800" onSubmit={e=>{
      e.preventDefault();
      void submit("close",{...Object.fromEntries(new FormData(e.currentTarget)),falsePositive});
    }}>
      <h4 className="font-semibold">事件复盘</h4>
      {Object.entries({cause:"根本原因",resolution:"处置结果",followUp:"后续改进"}).map(([name,label])=>
        <Textarea key={name} name={name} aria-label={label} placeholder={label} rows={2} required maxLength={1500}/>)}
      <label className="flex cursor-pointer items-center gap-2"><Checkbox checked={falsePositive}
        onChange={e=>mark(e.target.checked)}/>标记误报并提交规则调整建议</label>
      {falsePositive && <Textarea name="ruleFeedback" aria-label="规则调整建议" placeholder="涉及的规则和调整建议，供管理员复核" required maxLength={1500}/>}
      <button disabled={busy} className={primary}>提交复盘并结案</button>
    </form>}
    {error && <p role="alert" className="text-rose-600 dark:text-rose-300">{error}</p>}
    {item.wecom && <p className={muted}>企业微信 · {!item.wecom.configured?"未配置群机器人":item.wecom.link?"已配置群机器人与事件链接":"已配置群机器人，未配置有效的控制台 HTTPS 地址"}</p>}
    {!!item.activities.length && <ol className="max-h-80 space-y-3 overflow-auto border-t border-slate-200 pt-3 dark:border-slate-800">
      {[...item.activities].reverse().map(a=><li key={a.id}>
        <p className={muted+" break-all"}>{formatDateTime(a.at)} · {a.actor} · {actions[a.action]}{a.delivery && " · 群通知"+deliveries[a.delivery]}
          {!!a.emails.length && " · 邮件 "+[...new Set(a.emails.map(m=>deliveries[m.delivery]))].join("、")}</p>
        <p className="whitespace-pre-wrap break-words leading-6">{a.body}</p>
      </li>)}
    </ol>}
  </section>;
}

function Detail({item,onFact,open,refresh}:{refresh:()=>void;item:IncidentDetail;onFact:Props["onFact"];open:(id:string)=>void}) {
  return <>
    <section className={panel+" space-y-4 p-4 sm:p-5"}>
      <div className="flex flex-wrap items-center gap-3">
        <h2 className="break-all text-lg font-semibold">{item.businessName}</h2>
        <State item={item}/>
        <span className={muted}>{item.importance}业务 · 负责人 {item.owner||"未指定"} · 最高级别 {levels[item.severity]}</span>
        {item.previousId && <button className={link} onClick={()=>open(item.previousId!)}><History size={15}/>查看上次事件</button>}
      </div>
      <p className={muted}>开始 {formatDateTime(item.openedAt)} · 最近命中 {formatDateTime(item.lastSeenAt)}
        {item.endedAt && " · 结束 "+formatDateTime(item.endedAt)}</p>
      <dl className="grid grid-cols-2 gap-3 border-y border-slate-200 py-4 sm:grid-cols-4 dark:border-slate-800">
        {[["异常信号",item.count],["告警资源",item.resources],[item.kinds.includes("gateway")?"关联目标":"相关接口",item.endpoints],
          ["5xx 次数 / 窗口请求量",item.failures===null?"—":item.failures.toLocaleString()+" / "+item.requests?.toLocaleString()]].map(([name,value])=>
          <div key={name}><dt className={muted}>{name}</dt><dd className="mt-1 text-xl font-semibold">{value}</dd></div>)}
      </dl>
      <RiskProgress item={item}/>
      {item.related.length>0 && <div className="flex flex-wrap items-center gap-3">
        <span className={muted}>共享同一资源告警的其他业务</span>
        {item.related.map(r=><button key={r.id} className={link+" break-all"} onClick={()=>open(r.id)}>{r.businessName}<ArrowRight size={14}/></button>)}
      </div>}
      <p className={muted}>同一业务 5 分钟内的异常按时间关联，因果关系需另行核实。请求量取 5xx 失败次数最多的单个窗口。结束表示所有信号均已退出活跃列表，业务恢复需单独确认。</p>
    </section>
    <Workflow key={item.id} item={item} refresh={refresh}/>
    <IncidentDiagnosis data={item.diagnosis}/>
    <Timeline item={item} onFact={onFact} refresh={refresh}/>
  </>;
}

export function IncidentsTab({initialScope,initialId,onFact,onAttempts}:Props) {
  const [scope,setScope] = useState(initialScope);
  const [status,setStatus] = useState("open");
  const [kind,setKind] = useState("all");
  const [query,search] = useState("");
  const [page,turn] = useState(1);
  const [size,resize] = useState(10);
  const [id,open] = useState(initialId??"");
  const [revision,refresh] = useState(0);
  const [error,warn] = useState("");
  const [data,setData] = useState<{key:string;result:IncidentPage|IncidentDetail}>();
  const direct = useRef(!!initialScope);
  const key = new URLSearchParams(id?{id}:{status,kind,q:query.trim(),page:String(page),pageSize:String(size),
    ...(scope && {businessId:scope.id})}).toString();
  const result = data && (data.key===key || (!error && samePageScope(data.key,key)))?data.result:undefined;
  useEffect(()=>{
    const c = new AbortController();
    let timer:ReturnType<typeof setTimeout>;
    const load = async ()=>{
      try {
        const value = await apiFetch<IncidentPage|IncidentDetail>("/api/v1/incidents?"+key,{signal:c.signal});
        if (c.signal.aborted) return;
        setData({key,result:value});
        warn("");
        if (direct.current && "rows" in value && value.total===1 && value.rows.length===1) open(value.rows[0].id);
        direct.current=false;
      } catch(e) {
        if (!c.signal.aborted) warn(e instanceof Error?e.message:"事件读取失败");
      }
      if (!c.signal.aborted) timer=setTimeout(load,60000);
    };
    warn("");
    timer=setTimeout(load,query && !id?250:0);
    return ()=>{c.abort();clearTimeout(timer);};
  },[key,revision,id,query]);
  return <section className="min-w-0 space-y-4 text-sm tabular-nums">
    <div className="flex flex-wrap items-center gap-3">
      {id ? <button className={button} onClick={()=>open("")}><ArrowLeft size={15}/>返回事件列表</button> : <>
        {scope ? <><strong className="break-all">{scope.name}</strong><button className={link} onClick={()=>{setScope(undefined);turn(1);}}>全部业务</button></> :
          <Input className="sm:w-60" value={query} maxLength={100} aria-label="搜索业务" placeholder="搜索业务" onChange={e=>{search(e.target.value);turn(1);}}/>}
        <Select ariaLabel="筛选事件状态" className="w-32" value={status} onChange={v=>{setStatus(v);turn(1);}}
          options={Object.entries(statuses).map(([value,label])=>({value,label}))}/>
        <Select ariaLabel="筛选信号来源" className="w-40" value={kind} onChange={v=>{setKind(v);turn(1);}}
          options={Object.entries({all:"全部来源",security:"安全事件",operations:"运行事件",...kinds}).map(([value,label])=>({value,label}))}/>
      </>}
      <button className={button+" ml-auto"} onClick={()=>refresh(n=>n+1)}><RefreshCw size={15}/>刷新</button>
    </div>
    {!id && <p className={muted}>按业务、对象与行为归组{onFact && " · 未关联事件的异常可在告警明细中查看"}
      {onAttempts && <button type="button" className={link} onClick={onAttempts}>查看攻击尝试<ArrowRight size={14}/></button>}</p>}
    {error && <p role="alert" className="text-rose-600 dark:text-rose-300">{error}{result && "，当前显示上次结果。"}</p>}
    {!result && !error && <p>读取事件中…</p>}
    {result && ("signals" in result ? <Detail refresh={()=>refresh(n=>n+1)} item={result} onFact={onFact} open={open}/> :
      <div className={panel+" divide-y divide-slate-200 dark:divide-slate-800"}>
        {!result.total && <p className={muted+" p-8 text-center"}>当前筛选下暂无事件</p>}
        <PageViewport page={result.page} pageSize={size} total={result.total} loading={data?.key!==key} className="divide-y divide-slate-200 dark:divide-slate-800">
          {result.rows.map(item=><button key={item.id} className="flex w-full items-center gap-3 p-4 text-left hover:bg-slate-400/5" onClick={()=>open(item.id)}>
          <div className="grid min-w-0 flex-1 items-center gap-3 xl:grid-cols-3">
            <div className="space-y-2">
              <div className="flex flex-wrap items-center gap-2"><strong className="break-all">{item.businessName}</strong>
                <State item={item}/><span className="break-all text-xs text-cyan-700 dark:text-cyan-300">{stageLabel(item)}{item.assignee?" · "+item.assignee:!item.closedAt && " · 待分派"}</span>{item.previousId && <span className="text-xs text-amber-600 dark:text-amber-300">复发</span>}</div>
              {item.closureHint && <p className="text-xs text-cyan-700 dark:text-cyan-300">可核对研判后结案</p>}
              {item.ruleFeedback && <p className="break-words text-xs">规则建议 · {item.ruleFeedback}</p>}
              <p className={muted+" break-all"}>{item.importance} · {item.owner||"未指定负责人"} · 最高级别 {levels[item.severity]}</p>
            </div>
            <div><RiskProgress item={item}/><p>{item.kinds.map(k=>kinds[k]).join(" · ")}</p>
              <p className={muted+" mt-1"}>{item.activeCount<item.count&&"活跃 "+item.activeCount+" / 共 "}{item.count} 条信号 · {item.resources} 项资源 · {item.endpoints} 个{item.kinds.includes("gateway")?"目标":"接口"}
                {item.failures!==null && " · 5xx 峰值 "+item.failures+" 次"}</p></div>
            <div className={muted+" xl:text-right"}><p>开始 {formatDateTime(item.openedAt)}</p>
              <p>{item.endedAt?"结束":"最近命中"} {formatDateTime(item.endedAt??item.lastSeenAt)}</p></div>
          </div>
          <ChevronRight size={16} className="shrink-0 text-slate-400"/>
        </button>)}
        </PageViewport>
        <Pagination page={data?.key===key?result.page:page} pageSize={size} total={result.total} className="px-4"
          onPageChange={turn} onPageSizeChange={n=>{resize(n);turn(1);}}/>
      </div>)}
  </section>;
}
