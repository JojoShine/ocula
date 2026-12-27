"use client";

import { useEffect, useRef, useState, type ReactNode } from "react";
import { LayoutDashboard, List, Minimize, Maximize, ArrowUpRight, HeartPulse, Radio, Workflow, ArrowRight, ChartNoAxesColumn, ChevronDown, RefreshCw } from "lucide-react";
import { healthPage, type BusinessHealth, thresholds, windowCount, windowMs, type HealthPage, type HealthState } from "@/lib/business-health";
import {BusinessDrilldown,type BusinessScope} from "./BusinessDrilldown";
import {ServerErrors,type ErrorWindow} from "./ServerErrors";
import { WorkbenchBoard } from "./WorkbenchBoard";
import styles from "./WorkbenchBoard.module.css";
import { WorkbenchHeading } from "./WorkbenchHeading";
import { WorkbenchTasks, RecentChanges, type Brief } from "./WorkbenchTasks";
import { BusinessCheckSetup } from "./BusinessCheckSetup";
import { WorkbenchSignal } from "./WorkbenchSignal";
import { apiFetch, type NavTabId } from "@/lib/ui-types";
import { Input } from "./ui/Input";
import { Pagination, PageViewport } from "./ui/Pagination";

const panel = "rounded-xl border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900";
const muted = "text-xs text-slate-500 dark:text-slate-400";
const link = "inline-flex items-center gap-1 font-medium text-cyan-700 hover:underline dark:text-cyan-300";
const tone:Record<HealthState,string> = {
  "业务故障":"text-rose-700 dark:text-rose-300 bg-rose-500/10",
  "运行异常":"text-orange-700 dark:text-orange-300 bg-orange-500/10",
  "监控不完整":"text-slate-600 dark:text-slate-300 bg-slate-500/10",
  "业务空闲":"text-sky-700 dark:text-sky-300 bg-sky-500/10",
  "运行正常":"text-emerald-700 dark:text-emerald-300 bg-emerald-500/10",
};
const filters = ["全部业务","需处理","业务故障","运行异常","监控不完整","业务空闲","运行正常"] as const;
type Row = HealthPage["systems"][number];
const percent = (n:number|null)=>n===null ? "—" : n.toFixed(2)+"%";
const count = (n:number)=>n.toLocaleString("zh-CN");
const minutes = windowMs/60000;

type Actions = {onOpen:(id:string)=>void; onIncidents:(business:Pick<Row,"id"|"name">)=>void};
function Details({row,onOpen,onIncidents,onEnabled,errors}:Actions & {errors?:()=>void;row:Row;onEnabled?:()=>void}) {
  const {current,previousRate,abnormalWindows,paths} = row;
  return <div className="space-y-3 border-t border-slate-200 bg-slate-50 p-4 dark:border-slate-800 dark:bg-slate-950/50">
    <div className="flex flex-wrap items-center justify-between gap-3">
      <h3 className="inline-flex items-center gap-2 font-semibold"><ChartNoAxesColumn size={16}/>近 {minutes} 分钟观测</h3>
      <div className="flex flex-wrap gap-4">
        {errors&&<button className={link} onClick={errors}>5xx 明细<ArrowRight size={15}/></button>}
        <button className={link} onClick={()=>onIncidents({id:row.id,name:row.name})}>关联事件<ArrowRight size={15}/></button>
        <button className={link} onClick={()=>onOpen(row.id)}>业务详情<ArrowRight size={15}/></button>
      </div>
    </div>
    {row.reasons.length>0 && <p className="leading-5">{row.reasons.join(" · ")}</p>}
    <div className="space-y-2">
      <h4 className="font-medium">被动采集 · {row.collectors.length} 个节点</h4>
      {row.collectors.map(c=><div key={c.key} className="flex flex-wrap items-center gap-x-3 gap-y-1">
        <span className="break-all">{c.name}</span><span className={muted}>{c.source}</span>
        <span className={c.state==="正常"?"text-emerald-700 dark:text-emerald-300":"text-amber-700 dark:text-amber-300"}>{c.state}</span>
      </div>)}
      {!row.collectors.length && <p className={muted}>暂无匹配节点，可在业务详情核对 API 归属和关联资源。</p>}
    </div>
    {row.needsCheck && onEnabled && <details>
      <summary className="cursor-pointer text-cyan-700 dark:text-cyan-300">配置 HTTP(S) 主动检查（可选）</summary>
      <div className="mt-3"><BusinessCheckSetup key={row.checkSuggestion?.url} suggestion={row.checkSuggestion} id={row.id} onEnabled={onEnabled}/></div>
    </details>}
    {!row.needsCheck && <p className={muted}>已启用 {row.activeChecks} 项主动检查 · 24h 可用率 {percent(row.availability)} · 平均耗时 {row.checkMs===null?"—":count(row.checkMs)+" ms"}</p>}
    {current.requests>0 && <p className="leading-6">
      {abnormalWindows>0 && <strong className="mr-2 text-rose-700 dark:text-rose-300">
        {abnormalWindows===1 ? "本窗口 5xx 异常" : `近 ${abnormalWindows*minutes} 分钟，连续 ${abnormalWindows} 个窗口异常`}
        {abnormalWindows===windowCount && "（已达回看上限）"}
      </strong>}
      {current.known ? <>已记录 {count(current.known)} 次响应状态，5xx 占比 {percent(current.rate)}，前一窗口 {percent(previousRate)}。</>
        : current.requests ? "请求缺少响应状态码，无法计算错误率。" : null}
      {current.known>0 && current.known<thresholds.known && `有效状态码 ${current.known}/${thresholds.known} 条，暂不判定 5xx 异常。`}
    </p>}
    {paths.length>0 && <div className="space-y-2">
      <p className={muted}>5xx 最多的接口（最多 5 个）</p>
      {paths.map(p=><div key={JSON.stringify([p.host,p.observedPort,p.method,p.normalizedPath])} className="flex flex-wrap justify-between gap-2">
        <code className="break-all text-xs">{p.method} {p.host}{p.observedPort?":"+p.observedPort:""}{p.normalizedPath}</code>
        <span className="text-xs">5xx {count(p.failures)} 次 / 已知状态 {count(p.known)} 次</span>
      </div>)}
    </div>}
    <p className={muted}>{row.apis} 个 API · {row.alerts} 条资源告警</p>
  </div>;
}

function HealthSummary({data, onOpen, brief,errors}: {errors?:()=>void;data: HealthPage; onOpen: Actions["onOpen"]; brief?:Brief}) {
  const {traffic, counts} = data;
  const urgent = counts["需处理"];
  const missing = counts["监控不完整"];
  const headline = counts["业务故障"] ? `${counts["业务故障"]} 个业务出现故障` : urgent ? `${urgent} 个业务需要处理` : brief?.unlinked ? `${brief.unlinked} 条告警尚未关联事件`
    : brief?.total ? `${brief.total} 件业务事件待跟进` : missing ? `${missing} 个业务需补全监控` : "当前未发现运行异常";
  const metrics = [
    {label: `${minutes} 分钟请求`, value: traffic.requests ? count(traffic.requests) : "—"},
    {label: "5xx 占比", value: percent(traffic.rate)},
    {label: "已关联 API", value: count(traffic.apis)},
  ];
  if (!counts["全部业务"]) return <div className="relative isolate overflow-hidden p-5">
    <WorkbenchSignal/>
    <div className="relative sm:w-1/2">
      <h2 className="text-xl font-semibold">接入第一个业务系统</h2>
      <p className="mt-2 leading-6 text-slate-500 dark:text-slate-400">关联 API 查看请求量和错误率，可按需开启 HTTP(S) 检查。</p>
      <button onClick={()=>onOpen("")} className={link+" mt-4"}>前往业务系统<ArrowRight size={16}/></button>
    </div>
  </div>;
  return <div className="flex flex-wrap items-center justify-between gap-5 p-4 sm:p-5">
    <div>
      <h2 className="text-xl font-semibold tracking-tight sm:text-2xl">{headline}</h2>
      <p className={muted+" mt-2"}>共 {counts["全部业务"]} 个业务 · 正常 {counts["运行正常"]} · 空闲 {counts["业务空闲"]} · 监控不完整 {missing} · 异常或故障 {counts["运行异常"]+counts["业务故障"]}</p>
      <p className={muted+" mt-2"}>被动采集正常 {data.coverage.passive}/{counts["全部业务"]} · 主动检查已启用 {data.coverage.active}/{counts["全部业务"]}</p>
    </div>
    <dl className="flex flex-wrap gap-x-6 gap-y-2 sm:gap-x-10">
      {metrics.map(metric=><div key={metric.label}>
        <dt className={muted}>{metric.label}</dt>
        <dd className="mt-1 text-lg font-semibold tracking-tight">{errors&&metric.label==="5xx 占比"?<button className={link} onClick={errors}>{metric.value} <ArrowRight size={15}/></button>:metric.value}</dd>
      </div>)}
    </dl>
  </div>;
}

const shortcuts = [
  {id:"agents", label:"Agent 管理", description:"安装探针，发现日志源", icon:Radio},
  {id:"monitors", label:"服务监控", description:"添加服务可用性检查", icon:HeartPulse},
  {id:"topology", label:"业务拓扑", description:"查看业务与资源的依赖关系", icon:Workflow},
] as const;

export function BusinessHealthTab({onOpen,onIncidents,onNavigateTab,onTask,onFact,sample,sampleErrors,sampleBrief,visible=true,scopeControls}:Actions & {scopeControls?:ReactNode; visible?:boolean; onTask:(id:string)=>void; onFact?:(id:string)=>void; sampleErrors?:(scope:ErrorWindow)=>void; sampleBrief?:Brief; sample?: BusinessHealth; onNavigateTab:(tab:NavTabId,priority?:boolean)=>void}) {
  const [data,setData] = useState<HealthPage>();
  const [brief,setBrief] = useState<Brief|undefined>(sampleBrief);
  const [failed,warn] = useState(false);
  const snapshot = useRef(0);
  const refreshAt = useRef(0);
  const [loaded,setLoaded] = useState("");
  const [error,setError] = useState(false);
  const [version,refresh] = useState(0);
  const [filter,setFilter] = useState<string>("全部业务");
  const [query,search] = useState("");
  const [enabled,notify] = useState("");
  const [expanded,expand] = useState("");
  const [page,turn] = useState(1);
  const [size,resize] = useState(10);
  const request = new URLSearchParams({health:"1", view:"list", filter, q:query.trim(), page:String(page), pageSize:String(size)}).toString();
  useEffect(()=>{
    if (sample || !visible) return;
    const c=new AbortController();
    let timer:ReturnType<typeof setTimeout>;
    async function load(){
      try {
        const value=await apiFetch<Brief>("/api/v1/workbench",{signal:c.signal});
        if (!c.signal.aborted) {setBrief(value);warn(false);}
      } catch { if (!c.signal.aborted) {setBrief(undefined);warn(true);} }
      if (!c.signal.aborted) timer=setTimeout(load,60000);
    }
    void load();
    return ()=>{c.abort();clearTimeout(timer);};
  },[sample,version,visible]);
  useEffect(()=>{
    if (!visible) {snapshot.current=0;return;}
    const controller = new AbortController();
    const {signal} = controller;
    let timer:ReturnType<typeof setTimeout>;
    async function load() {
      try {
        const result = sample ? healthPage({...sample, at:Date.now()}, page, size, filter, query.trim().toLowerCase())
          : await apiFetch<HealthPage>("/api/v1/businesses?"+request+"&at="+snapshot.current,{signal});
        if (signal.aborted) return;
        if (snapshot.current !== result.at) refreshAt.current = Date.now() + 60000;
        snapshot.current = result.at;
        setData(result);
        setLoaded(request);
        setError(false);
        if (result.pagination.page !== page) turn(result.pagination.page);
      } catch {
        if (!signal.aborted) { setError(true); refreshAt.current = Date.now() + 60000; }
      }
      if (!signal.aborted) timer=setTimeout(() => { snapshot.current = 0; void load(); }, Math.max(0, refreshAt.current - Date.now()));
    }
    const start = setTimeout(load,query.trim()?220:0);
    return ()=>{controller.abort();clearTimeout(start);clearTimeout(timer);};
  },[visible,version,request,page,query,sample,size,filter]);

  const hasSystems = !!data?.counts["全部业务"];
  const ready = loaded === request;
  const [errors,inspect]=useState<ErrorWindow>();
  const [scope,drill]=useState<BusinessScope>();
  const showErrors=sample?sampleErrors:inspect;
  const [detail,setDetail]=useState(false);
  const root=useRef<HTMLElement>(null);
  const [present,setPresent]=useState(false);
  const [fullscreen,setFullscreen]=useState(false);
  useEffect(()=>{
    const element=root.current;
    const sync=()=>setFullscreen(document.fullscreenElement===element);
    const exit=(event:KeyboardEvent)=>{if(event.key==="Escape") setPresent(false);};
    document.addEventListener("fullscreenchange",sync);
    document.addEventListener("keydown",exit);
    return ()=>{
      document.removeEventListener("fullscreenchange",sync);
      document.removeEventListener("keydown",exit);
    };
  },[]);
  const board=hasSystems && !detail;
  const showingDetails=hasSystems && detail;
  const large=fullscreen || present;
  useEffect(()=>{
    if (visible && board) return;
    setPresent(false);
    if (document.fullscreenElement===root.current && document.fullscreenElement) void document.exitFullscreen();
  },[visible,board]);
  async function toggleSize() {
    if (fullscreen) return document.exitFullscreen();
    if (present || !root.current?.requestFullscreen) {setPresent(!present);return;}
    try {await root.current.requestFullscreen();}
    catch {setPresent(true);}
  }
  return <section ref={root} className={[styles.surface,board?styles.fit:"",present?styles.present:""].join(" ")}>
    {scope&&visible&&<BusinessDrilldown scope={scope} close={()=>drill(undefined)} onFact={id=>{drill(undefined);onFact?.(id);}}/>}
    {errors&&<ServerErrors scope={errors} close={()=>inspect(undefined)}/>}
    <div className={styles.toolbar}>
      <WorkbenchHeading title={showingDetails?"运行明细":"综合看板"}
        description={showingDetails?"按业务查看请求量、错误和监控状态，排查服务异常。":undefined}>
        {data && <time data-stale={error} dateTime={new Date(data.at).toISOString()}>
          {error?"上次更新":"每分钟更新"} · {new Date(data.at).toLocaleTimeString("zh-CN",{hour12:false})}
        </time>}
      </WorkbenchHeading>
      {!large && scopeControls && <aside className="order-last w-full lg:order-none lg:ml-auto lg:w-auto">{scopeControls}</aside>}
      <div>
        {hasSystems && <button onClick={()=>setDetail(!detail)}>
          {detail?<><LayoutDashboard/>返回看板</>:<><List/>运行明细</>}
        </button>}
        <button title="刷新" aria-label="刷新" onClick={()=>{snapshot.current=0;refresh(n=>n+1);}}><RefreshCw/></button>
        {board && <button title={large?"退出全屏":"全屏看板"} aria-label={large?"退出全屏":"全屏看板"}
          onClick={toggleSize}>{large?<Minimize/>:<Maximize/>}</button>}
      </div>
    </div>

    {enabled && <div role="status" className="flex items-center justify-between gap-2 rounded-lg bg-emerald-500/10 p-3 text-emerald-700 dark:text-emerald-300">
      <span className="break-all">{enabled} 已关联可用性检查，下一轮采样后更新状态。</span>
      <button type="button" className="shrink-0 text-xs underline" onClick={()=>notify("")}>关闭</button>
    </div>}
    {error && <p role="alert" className="text-rose-600 dark:text-rose-300">业务指标读取失败，{data?"当前显示上次结果。":"请刷新重试。"}</p>}
    {!data && !error && <div role="status" className={panel+" flex h-56 items-center justify-center motion-safe:animate-pulse "+muted}>正在读取业务指标…</div>}
    {failed && <p role="alert" className="text-amber-700 dark:text-amber-300">待办和近期变化读取失败，请刷新或前往 <button className={link} onClick={()=>onNavigateTab("incidents")}>事件中心</button> 核查。</p>}
    {board && data ? <WorkbenchBoard onErrors={showErrors} demo={!!sample} data={data} brief={brief} go={onNavigateTab}
      open={sample?onOpen:(business,name,expected,failures)=>drill({business,name,expected,at:data.at,view:failures?"failures":"requests"})} task={onTask} onFact={onFact}
      filter={state=>{setFilter(state);turn(1);search("");expand("");setDetail(true);}}/> : data && <>
    {!brief && !failed && !sample && <p className={muted} role="status">正在读取未结事件…</p>}
    <div className={panel}><HealthSummary errors={showErrors && (()=>showErrors({at:data.at,minutes,expected:data.traffic.failures,group:"assigned"}))} data={data} onOpen={onOpen} brief={brief}/></div>
    {brief && !hasSystems && <WorkbenchTasks data={brief} open={onTask} go={onNavigateTab}/>}
    {brief && !hasSystems && <RecentChanges data={brief} go={onNavigateTab}/>}
    {!hasSystems && <section>
      <h2 className="mb-3 mt-6 font-semibold">常用入口</h2>
      <div className="grid gap-3 md:grid-cols-3">
        {shortcuts.map(({id,label,description,icon:Icon})=><button key={id} onClick={()=>onNavigateTab(id)}
          className={panel+" group p-5 text-left transition-colors hover:border-slate-400 dark:hover:border-slate-600"}>
          <span className="flex items-center justify-between">
            <Icon size={20} className="text-cyan-600 dark:text-cyan-400"/>
            <ArrowUpRight size={16} className="text-slate-400 group-hover:text-cyan-500"/>
          </span>
          <strong className="mb-1 mt-4 block font-semibold">{label}</strong>
          <span className={muted}>{description}</span>
        </button>)}
      </div>
    </section>}
    {hasSystems && <>
      <div className={panel+" overflow-hidden"}>
        <div className="flex flex-wrap items-center justify-between gap-3 p-4">
          <h2 className="font-semibold">业务运行</h2>
          <div className="flex flex-wrap items-center gap-1 sm:mr-auto">
            {filters.map((name)=><button key={name} aria-pressed={filter===name}
              onClick={()=>{setFilter(name);turn(1);expand("");}}
              className="rounded-md px-2.5 py-2 text-xs text-slate-500 hover:bg-slate-100 aria-pressed:bg-cyan-50 aria-pressed:font-medium aria-pressed:text-cyan-800 dark:text-slate-400 dark:hover:bg-slate-800 dark:aria-pressed:bg-cyan-950 dark:aria-pressed:text-cyan-300">
              {name} {data.counts[name]}
            </button>)}
          </div>
          <Input aria-label="搜索业务或负责人" className="w-full sm:w-56" placeholder="搜索业务或负责人" value={query} maxLength={200}
            onChange={e=>{search(e.target.value);turn(1);expand("");}}/>
        </div>
        <PageViewport {...data.pagination}>
          {!ready && !error && <p className="p-6 text-center" role="status">正在加载业务…</p>}
        {ready && !data.systems.length && <p className="p-6 text-center">没有符合条件的业务</p>}
        {ready && data.systems.map(row=>{
          const {id,state,importance,environment,owner,current:c} = row;
          const open = expanded===id;
          return <article key={id} className="border-t border-slate-200 dark:border-slate-800">
            <div className="relative grid w-full grid-cols-1 items-center gap-3 p-4 text-left hover:bg-slate-50 lg:grid-cols-3 dark:hover:bg-slate-800/50">
              <span className="flex min-w-0 items-center justify-between gap-3">
                <span className="min-w-0"><button type="button" aria-expanded={open} onClick={()=>expand(open?"":id)}
                  className="block break-all text-left font-bold after:absolute after:inset-0">{row.name}</button>
                  <span className={muted+" mt-1 block break-all"}>{importance} · {environment} · {owner||"未指定负责人"}</span>
                  {state==="监控不完整" && !open && <span className={muted+" mt-1 block break-all"}>{row.reasons[0]}</span>}
                  {row.risks>0 && <button type="button" aria-label={row.name+" · "+row.risks+" 条待处置风险"}
                    onClick={()=>sample?onNavigateTab("facts"):drill({business:id,name:row.name,expected:row.risks,at:data.at,view:"risks"})}
                    className="relative mt-1 flex items-center gap-1 text-xs text-rose-700 hover:underline dark:text-rose-300">
                    {row.risks} 条待处置风险 <ArrowUpRight size={13}/></button>}
                </span>
                <span className={"shrink-0 rounded-full px-2.5 py-1 text-xs "+tone[state]}>{state}</span>
              </span>
              <span className="flex items-center gap-2 lg:col-span-2">
                <span className="grid min-w-0 flex-1 grid-cols-2 gap-3 sm:grid-cols-4">
                  <span><span className={muted}>{minutes} 分钟请求</span><strong className="mt-1 block break-all">{c.requests || state==="业务空闲" ? count(c.requests) : "—"}</strong></span>
                  <span><span className={muted}>5xx 占比</span>
                    <span className="mt-1 block"><strong className={row.abnormalWindows?"text-rose-700 dark:text-rose-300":""}>{percent(c.rate)}</strong>
                      {!!c.known && <span className={muted}> · {count(c.failures)} 次{c.known<thresholds.known && "（样本少）"}</span>}</span>
                  </span>
                  <span><span className={muted}>被动采集</span><strong className="mt-1 block">{!row.apis?"未关联 API":row.collectors.length ? row.collectors.filter(n=>n.state==="正常").length+"/"+row.collectors.length+" 正常":"未匹配"}</strong></span>
                  <span><span className={muted}>{row.needsCheck?"主动检查":"24h 主动可用率"}</span>
                    <span className="mt-1 block">{row.needsCheck?"未启用":row.availability===null?"待采样":percent(row.availability)}</span></span>
                </span>
                <ChevronDown size={16} className={open?"rotate-180":""}/>
              </span>
            </div>
            {open && <Details errors={showErrors && (()=>showErrors({at:data.at,minutes,expected:c.failures,business:id,label:row.name,group:"assigned"}))} row={row} onOpen={onOpen} onIncidents={onIncidents}
              onEnabled={sample?undefined:()=>{notify(row.name);snapshot.current=0;refresh(n=>n+1);}}/>}
          </article>;
        })}
        </PageViewport>
        <Pagination className="px-4" page={data.pagination.page} total={data.pagination.total} pageSize={size} onPageChange={n=>{turn(n);expand("");}}
          onPageSizeChange={n=>{resize(n);turn(1);}}/>
      </div>
      {brief && <WorkbenchTasks data={brief} open={onTask} go={onNavigateTab}/>}
      {brief && <RecentChanges data={brief} go={onNavigateTab}/>}
      <details className={muted+" leading-6"}>
        <summary className="cursor-pointer">统计口径与异常判定</summary>
        <p>优先展示最多 5 件未结案事件，先看活跃信号，再按信号严重程度、业务重要性、处置期限和最近命中时间排序。每次只展示事件中优先级最高的一条信号。未关联事件的告警单独统计。</p>
        <p>“需处理”包括业务故障、运行异常和有待处置风险的业务。风险单独统计，可与运行状态重叠。</p>
        <p>全部启用的 HTTP(S) 检查均连续失败 3 次且采样有效时，标记为业务故障。服务检查异常、CPU、内存或磁盘超限、5xx 异常标记为运行异常。采集失败或缺少有效观测时，标记为监控不完整。主机安全和日志告警单独展示。</p>
        <p>未启用主动检查也可判断业务状态。按近 24 小时流量、入口映射和资产 IP 匹配采集节点。已关联 API、采集正常且近 {minutes} 分钟无请求时显示空闲。未关联 API 时需有效的主动检查。</p>
        <p>仅统计已归属且进入行为分析的实时 API 请求。每 {minutes} 分钟至少 {thresholds.known} 条已知状态码、{thresholds.failures} 次 5xx，且 5xx 占比达到 {thresholds.rate}% 或较前一窗口上升至少 {thresholds.increase} 个百分点时提示异常。比较时前窗也需满足样本量。最多回看 {windowCount} 个窗口。</p>
        <p>可用率和平均检查耗时取自启用的 HTTP(S) 检查，耗时仅计成功样本。资源异常需另行确认业务影响。缺少观测时显示“—”。</p>
      </details>
    </>}
    </>}
  </section>;
}
