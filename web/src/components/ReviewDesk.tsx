"use client";

import {useEffect,useRef,useState} from "react";
import {ChevronRight,RefreshCw,Search} from "lucide-react";
import {apiFetch,formatDateTime,type NavTabId} from "@/lib/ui-types";
import {domains,stages,priorities,reviewActions,type Review} from "@/lib/review";
import {BlockSummary,SourceBlock} from "./SourceBlock";
import {ArchivedLogs} from "./LogEvidence";
import {Input,Textarea} from "./ui/Input";
import {Pagination} from "./ui/Pagination";
import {buildPaginationMeta} from "@/lib/pagination";
import type {reviewPage} from "@/lib/review-page";
import {Select} from "./ui/Select";
import {FactsTab,type FactsTabProps} from "./FactsTab";

const link="text-sm text-cyan-700 hover:underline dark:text-cyan-300";
const muted="text-xs leading-5 text-slate-500 dark:text-slate-400";
const tab="rounded-lg px-3 py-2 text-sm hover:bg-slate-100 aria-pressed:bg-cyan-100 aria-pressed:text-cyan-800 dark:hover:bg-slate-800 dark:aria-pressed:bg-cyan-950 dark:aria-pressed:text-cyan-300";
const panel="min-w-0 rounded-xl border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900";
const when=(n:number)=>formatDateTime(new Date(n).toISOString());
const categories=Object.entries({"":"全部安全分类",...domains});
type Data=ReturnType<typeof reviewPage>&{locations:Record<string,string>;snapshot:string;guardConfigured:boolean;truncated:boolean;active:boolean;admin:boolean};
type Props=FactsTabProps&{go:(tab:NavTabId)=>void;query?:string;hostView?:boolean};

function Decision({row,done}:{row:Review;done:(id?:string)=>void}){
  const [action,set]=useState("");
  const [note,write]=useState("");
  const [days,time]=useState("7");
  const [busy,wait]=useState(false);
  const [error,warn]=useState("");
  const original=row.facts.length||row.id.startsWith("external:");
  const options=Object.entries(reviewActions).filter(([value])=>original?value==="incident"&&row.state!=="done":
    row.state==="done"?value==="reopen":value!=="reopen").map(([value,label])=>({value,label}));
  if(!options.length)return null;
  const exception=["ignore","accept"].includes(action);
  async function save(){
    wait(true);warn("");
    try{
      const result=await apiFetch<{id?:string}>("/api/v1/review",{method:"POST",body:JSON.stringify({
        id:row.id,revision:row.revision,action,note,...(exception&&{days:Number(days)})})});
      done(result.id);
    }catch(e){warn(e instanceof Error?e.message:"保存失败")}finally{wait(false)}
  }
  return <div className="space-y-2 border-t border-slate-200 pt-3 dark:border-slate-800">
    <div className="flex gap-2"><Select ariaLabel="处置" placeholder="选择处置方式" className="w-44" value={action} options={options} onChange={set}/>
      {exception&&<Select ariaLabel="例外有效期" className="w-32" value={days} options={["1","7","30"].map(value=>({value,label:value+" 天"}))} onChange={time}/>}</div>
    {action&&<><p className={muted}>{action==="incident"?"创建管理员可见的处置任务，关联本组证据。":exception?"仅本组有效，到期后重新评估。":"操作记录保存在本组，仅改变研判结论。"}不执行封禁或主机变更。</p>
      <Textarea aria-label="处置依据" maxLength={240} value={note} onChange={e=>write(e.target.value)} placeholder="填写处置依据，至少 2 个字"/>
      <button className="rounded-lg bg-cyan-700 px-3 py-2 text-sm text-white disabled:opacity-40" disabled={busy||note.trim().length<2} onClick={save}>确认提交</button>
      {error&&<span role="alert" className="ml-2 text-sm text-rose-500">{error}</span>}</>}
  </div>;
}

function addresses(r:Review){
  return r.webSources?.length?[...new Set(r.webSources.map(s=>s.ip))]:r.origins;
}

function SourceSummary({r,showGuard}:{r:Review;showGuard:boolean}){
  const ips=addresses(r);
  if(!ips.length)return null;
  return <p className="my-1 break-all text-xs">来源 IP　<span className="font-mono font-semibold">{ips[0]}</span>
    {ips.length>1?" 等 "+ips.length+" 个":r.webSources?.[0].mode==="unverified"?" · 待核实":""}
    {showGuard&&r.webSources?.length===1&&<BlockSummary source={r.webSources[0]}/>}</p>;
}

function SourceAddress({ip,location}:{ip:string;location:string}){
  return <span className="inline-flex min-w-0 flex-wrap items-center gap-x-2">
    <strong className="break-all font-mono">{ip}</strong>
    <span className={muted} title="IP 归属地仅供参考">{location}</span>
  </span>;
}

function Detail({r,props,data,refresh,inspect}:{r:Review;props:Props;data:Data;refresh:()=>void;inspect:(id:string)=>void}){
  const [page,setPage]=useState(1);
  const evidence=buildPaginationMeta(r.details.length,page,10);
  const start=(evidence.page-1)*evidence.pageSize;
  const [alert,show]=useState("");
  const log=r.alerts.find(a=>a.id===alert);
  return <article className={panel+" space-y-4 overflow-y-auto p-4 text-sm [overflow-wrap:anywhere]"}>
    <div>
      <p className={muted}>{domains[r.domain]}　·　{stages[r.state]}　·　{priorities[r.priority]}优先级</p>
      <h2 className="my-1 text-lg font-semibold">{r.title}</h2><p>{r.target}</p>
    </div>
    <div className="grid grid-cols-2 gap-2 rounded-lg bg-slate-50 p-3 dark:bg-slate-800/60">
      <p><span className={muted}>首次记录</span><br/>{when(r.first)}</p><p><span className={muted}>最近记录</span><br/>{when(r.last)}</p>
      <p><span className={muted}>累计</span><br/>{r.count} {r.countLabel??"次"}</p><p><span className={muted}>证据结论</span><br/>{r.verdict}</p>
    </div>
    {r.recommendation&&<p className="text-sm leading-6"><span className={muted}>处理建议　</span>{r.recommendation}</p>}
    <p className={muted}>来源与关联对象　{r.sources.join(" · ")||"待核对"}</p>
    {r.webSources?.length?<section aria-label="来源 IP" className="space-y-1">
      <h3 className={muted}>来源 IP · {addresses(r).length} 个</h3>
      {data.admin&&!data.guardConfigured&&<button className={link} onClick={()=>props.go("ip-guard")}>未接入封禁站点 · 查看配置 →</button>}
      <div className="max-h-52 overflow-y-auto">{r.webSources.map(s=>
        <div key={s.host+"/"+s.ip} className="flex flex-wrap items-center gap-2 py-1">
          <SourceAddress ip={s.ip} location={data.locations[s.ip]}/>
          {r.webSources!.length>1&&<span className={muted}>{s.host}</span>}
          {s.mode==="unverified"?<span className="text-xs text-amber-600">来源待核实</span>:s.mode==="protected"?<span className={muted}>受保护地址</span>:
            data.admin&&<SourceBlock source={s} reason={r.title+" · "+s.host}/>}
        </div>)}</div>
    </section>:r.origins.length?<section aria-label="来源 IP" className="space-y-1">
      <h3 className={muted}>来源 IP · {r.origins.length} 个</h3>
      <div className="flex max-h-52 flex-col gap-1 overflow-y-auto">{r.origins.map(ip=>
        <SourceAddress key={ip} ip={ip} location={data.locations[ip]}/>)}</div>
      {r.domain==="host"&&<p className={muted}>SSH 不在 Web 入口封禁范围内</p>}
    </section>:
      (r.domain==="web"||r.domain==="api")&&<p className={muted}>来源 IP · 当前证据未保留可用地址</p>}
    {!!r.related?.length&&<p className={muted}>相同 IP 线索，尚未合并　{r.related.join(" / ")}</p>}
    <div className="flex flex-wrap gap-3">
      {r.links.map(id=><button className={link} key={id} onClick={()=>props.onIncident?.(id)}>查看事件 {id.slice(-6)} →</button>)}
      {r.facts.map((id,i)=><button className={link} key={id} onClick={()=>inspect(id)}>接口证据与处置 {i+1} →</button>)}
      {r.id.startsWith("external:")?<button className={link} onClick={()=>props.go("external-alerts")}>第三方告警与归属 →</button>:
        <button className={link} onClick={()=>props.go(({web:"attack-events",api:"behavior",host:"devices",network:"observations",patch:"devices"} as const)[r.domain])}>
          {{web:"攻击记录",api:"行为分析",host:"主机设备",network:"异常外联",patch:"版本与固件"}[r.domain]} →</button>}
    </div>
    {data.admin&&r.alerts.map((a,i)=><button key={a.id} className={link+" mr-3"} onClick={()=>show(a.id)}>查看告警 {i+1} 留证</button>)}
    {log&&<ArchivedLogs key={alert} archive="security" agentId={log.agentId} alertId={alert}/>}
    {data.active&&data.admin&&!r.links.length&&<Decision row={r} done={id=>{refresh();if(id)props.onIncident?.(id)}}/>}
    {!!r.history.length&&<div><h3 className="font-medium">处置历史</h3>{r.history.map((h,i)=><p key={i} className={muted}>{h}</p>)}</div>}
    <div>
      <div className="mb-2 flex flex-wrap items-center gap-x-3 gap-y-2">
        <h3 className="font-medium">证据明细</h3>
        {evidence.totalPages>1&&<Pagination {...evidence} onPageChange={setPage} label="证据明细分页" className="min-w-0 flex-1 basis-60 !border-0 !py-0"/>}
      </div>
      {r.details.slice(start,start+evidence.pageSize).map((d,i)=><p className={muted+" border-t border-slate-200 py-2 dark:border-slate-800"} key={start+i}>{d}</p>)}
    </div>
  </article>;
}

export function ReviewDesk(props:Props){
  const [detail,inspect]=useState<string|undefined>(props.initialFactId??(props.initialRuleCode||props.initialConfirmed||props.externalAlertId?"":undefined));
  const [data,load]=useState<Data>();
  const [error,warn]=useState("");
  const [revision,refresh]=useState(0);
  const [stage,filter]=useState(props.query||props.hostView?"auto":"pending");
  const [domain,choose]=useState(props.hostView?"host":"");
  const [query,search]=useState(props.query??"");
  const [id,open]=useState("");
  const [page,setPage]=useState(1);
  const [term,setTerm]=useState(query);
  const [loading,setLoading]=useState(false);
  const snapshot=useRef("");
  function goPage(n:number){setPage(n);open("")}
  function reload(){snapshot.current="";refresh(n=>n+1)}
  useEffect(()=>{
    if(query===term)return;
    const timer=setTimeout(()=>{setTerm(query);goPage(1)},250);
    return ()=>clearTimeout(timer);
  },[query,term]);
  useEffect(()=>{
    if(detail!==undefined){snapshot.current="";return}
    const controller=new AbortController();
    warn("");setLoading(true);
    const params=new URLSearchParams({page:String(page),stage,domain,q:term,snapshot:snapshot.current});
    apiFetch<Data>("/api/v1/review?"+params,{signal:controller.signal,cache:"no-store"}).then(v=>{
      if(controller.signal.aborted)return;
      snapshot.current=v.snapshot;
      load(v);
      if(page!==v.pagination.page)setPage(v.pagination.page);
    }).catch(e=>{if(!controller.signal.aborted){load(undefined);warn(e.message)}})
      .finally(()=>{if(!controller.signal.aborted)setLoading(false)});
    return ()=>controller.abort();
  },[revision,detail,page,stage,domain,term]);
  if(detail!==undefined)return <div className="flex min-h-0 flex-1 flex-col gap-2">
    <button className={link+" self-start"} onClick={()=>inspect(undefined)}>← 返回统一研判</button>
    <FactsTab {...props} initialFactId={detail||undefined}/></div>;
  const matches=data?.rows??[];
  const selected=stage==="auto"?data?.selected??"pending":stage;
  const current=matches.find(r=>r.id===id)??matches[0];
  return <section aria-label="统一风险研判" className="flex h-full min-h-0 flex-1 flex-col gap-3 overflow-y-auto">
    <div className="flex flex-wrap items-center gap-1">
      {Object.entries(stages).map(([key,label])=><button className={tab} key={key} aria-pressed={selected===key} onClick={()=>{filter(key);goPage(1)}}>{label}　{data?data.stageCounts[key]??0:"—"}</button>)}
      <button className={link+" ml-auto"} onClick={()=>inspect("")}>接口风险明细 →</button>
      <button className={tab} aria-label="刷新研判" onClick={reload}><RefreshCw size={16}/></button>
    </div>
    <div className="flex flex-wrap items-center gap-3">
      <div role="tablist" aria-label="安全分类" className="grid w-full grid-cols-2 gap-1 rounded-xl bg-slate-100 p-1 text-xs dark:bg-slate-800/70 sm:grid-cols-3 sm:text-sm xl:flex xl:w-auto">
        {categories.map(([key,label],i)=><button key={key} type="button" role="tab" id={"review-domain-"+(key||"all")}
          aria-selected={domain===key} aria-controls="review-results" tabIndex={domain===key?0:-1}
          className="flex items-center justify-center gap-1.5 rounded-lg px-2 py-2 font-medium hover:bg-slate-200 focus-visible:outline-cyan-500 aria-selected:bg-white aria-selected:text-cyan-800 aria-selected:shadow-sm dark:hover:bg-slate-700 dark:aria-selected:bg-cyan-950 dark:aria-selected:text-cyan-300"
          onClick={()=>{filter(selected);choose(key);goPage(1)}} onKeyDown={e=>{
            const n=categories.length;
            const next=e.key==="ArrowRight"?(i+1)%n:e.key==="ArrowLeft"?(i+n-1)%n:e.key==="Home"?0:e.key==="End"?n-1:-1;
            if(next<0)return;
            e.preventDefault();
            const button=e.currentTarget.parentElement!.querySelectorAll("button")[next];
            button.focus();button.click();
          }}>
          {label}<span className="text-xs tabular-nums opacity-75">{data?data.domainCounts[key]??0:"—"}</span>
        </button>)}
      </div>
      <label className="relative min-w-0 flex-1 basis-72"><Search size={15} className="pointer-events-none absolute left-3 top-3 z-10 text-slate-400"/><Input value={query} className="pl-9" placeholder="搜索主机、来源 IP、站点、路径或 CVE" onChange={e=>search(e.target.value)}/></label>
    </div>
    {error&&<p role="alert" className="text-rose-500">{error}</p>}
    {data&&!data.active&&<p className={muted}>对照预览 · 原有事件策略仍生效</p>}
    {data?.truncated&&<p className="text-amber-600">探测记录超过 2 万条，统计仅覆盖最近一批。</p>}
    <div role="tabpanel" id="review-results" aria-labelledby={"review-domain-"+(domain||"all")} className="flex flex-col lg:min-h-0 lg:flex-1">
    {!current||!data?<p className={panel+" p-8 text-center text-sm"}>{loading?"正在汇总风险…":data?"当前筛选下暂无风险组":error?"读取失败":"正在汇总风险…"}</p>:
      <div aria-busy={loading} inert={loading} className="grid gap-3 aria-busy:opacity-60 lg:min-h-0 lg:flex-1 lg:grid-cols-[clamp(320px,28vw,420px)_minmax(0,1fr)]">
        <div className={panel+" flex max-h-96 min-h-0 flex-col overflow-hidden lg:max-h-none"}>
          <div key={JSON.stringify([selected,domain,term,data.pagination.page])} className="min-h-0 flex-1 overflow-y-auto">{matches.map(r=>
          <button key={r.id} className="flex w-full items-center gap-2 border-b border-slate-200 p-4 text-left hover:bg-slate-50 aria-pressed:bg-cyan-50 dark:border-slate-800 dark:hover:bg-slate-800 dark:aria-pressed:bg-cyan-950" aria-pressed={current.id===r.id} onClick={()=>open(r.id)}>
            <div className="min-w-0 flex-1"><p className={muted}><span className={r.priority>1?"text-rose-500":"text-cyan-700 dark:text-cyan-300"}>{priorities[r.priority]}</span> · {domains[r.domain]}</p>
              <p className="truncate font-medium">{r.title}</p><p className={muted+" truncate"}>{r.target}</p>
              <SourceSummary r={r} showGuard={data.admin}/>
              {r.probeSummary&&<p className={muted+" my-1"}>{r.probeSummary}</p>}
              <p className={muted}>{r.count} {r.countLabel??"次"}{r.cveCount?" · "+r.cveCount+" 个 CVE":""} · {when(r.last)}</p></div><ChevronRight size={15}/>
          </button>)}</div>
          <Pagination {...data.pagination} compact onPageChange={goPage} label="研判列表分页" className="px-3"/>
        </div>
        <Detail key={current.id+(current.revision??"")} r={current} props={props} data={data} refresh={reload} inspect={inspect}/>
      </div>}
    </div>
  </section>;
}
