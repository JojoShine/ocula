"use client";

import { useEffect, useRef, useState } from "react";
import { Activity, ArrowUpRight, HeartPulse, Radio, Workflow, ArrowRight, Boxes, ChartNoAxesColumn, CheckCircle2, ChevronDown, CircleHelp, RefreshCw, TriangleAlert } from "lucide-react";
import { healthPage, type BusinessHealth, thresholds, windowCount, windowMs, type HealthPage, type HealthState } from "@/lib/business-health";
import { WorkbenchSignal } from "./WorkbenchSignal";
import { apiFetch, type NavTabId } from "@/lib/ui-types";
import { Input } from "./ui/Input";
import { Pagination } from "./ui/Pagination";

const panel = "rounded-xl border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900";
const muted = "text-xs text-slate-500 dark:text-slate-400";
const link = "inline-flex items-center gap-1 font-medium text-cyan-700 hover:underline dark:text-cyan-300";
const tone:Record<HealthState,string> = {
  "5xx 异常":"text-rose-700 dark:text-rose-300 bg-rose-500/10",
  "资源异常":"text-amber-700 dark:text-amber-300 bg-amber-500/10",
  "待处置风险":"text-amber-700 dark:text-amber-300 bg-amber-500/10",
  "数据不足":"text-slate-600 dark:text-slate-300 bg-slate-500/10",
  "监控正常":"text-emerald-700 dark:text-emerald-300 bg-emerald-500/10",
};
const filters = [
  {name:"全部业务",icon:Boxes,color:"text-cyan-600 dark:text-cyan-400"},
  {name:"需处理",icon:TriangleAlert,color:"text-rose-600 dark:text-rose-400"},
  {name:"数据不足",icon:CircleHelp,color:"text-slate-500 dark:text-slate-400"},
  {name:"监控正常",icon:CheckCircle2,color:"text-emerald-600 dark:text-emerald-400"},
] as const;
type Row = HealthPage["systems"][number];
const percent = (n:number|null)=>n===null ? "—" : n.toFixed(2)+"%";
const count = (n:number)=>n.toLocaleString("zh-CN");
const minutes = windowMs/60000;

type Actions = {onOpen:(id:string)=>void; onIncidents:(business:Pick<Row,"id"|"name">)=>void};
function Details({row,onOpen,onIncidents}:Actions & {row:Row}) {
  const {current,previousRate,abnormalWindows,paths} = row;
  return <div className="space-y-3 border-t border-slate-200 bg-slate-50 p-4 dark:border-slate-800 dark:bg-slate-950/50">
    <div className="flex flex-wrap items-center justify-between gap-3">
      <h3 className="inline-flex items-center gap-2 font-semibold"><ChartNoAxesColumn size={16}/>近 {minutes} 分钟观测</h3>
      <div className="flex gap-4">
        <button className={link} onClick={()=>onIncidents({id:row.id,name:row.name})}>关联事件<ArrowRight size={15}/></button>
        <button className={link} onClick={()=>onOpen(row.id)}>业务详情<ArrowRight size={15}/></button>
      </div>
    </div>
    <p className="leading-6">
      {abnormalWindows>0 && <strong className="mr-2 text-rose-700 dark:text-rose-300">
        {abnormalWindows===1 ? "本窗口 5xx 异常" : `近 ${abnormalWindows*minutes} 分钟，连续 ${abnormalWindows} 个窗口异常`}
        {abnormalWindows===windowCount && "（已达回看上限）"}
      </strong>}
      {current.known ? <>已记录 {count(current.known)} 次响应状态，5xx 占比 {percent(current.rate)}，前一窗口 {percent(previousRate)}。</>
        : current.requests ? "请求均缺少状态码，无法判断错误率。" : "未采集到实时 API 请求，无法判断业务是否空闲。"}
      {current.known<thresholds.known && `近 ${minutes} 分钟需至少 ${thresholds.known} 条带状态码的实时 API 请求，样本较少时不判定 5xx 异常。`}
      {row.resourceState==="数据不足" && "请在业务详情中检查 HTTP(S) 监控是否启用，关联资源是否已暂停或采样过期。"}
    </p>
    {paths.length>0 && <div className="space-y-2">
      <p className={muted}>5xx 最多的接口（最多 5 个）</p>
      {paths.map(p=><div key={JSON.stringify([p.host,p.observedPort,p.method,p.normalizedPath])} className="flex flex-wrap justify-between gap-2">
        <code className="break-all text-xs">{p.method} {p.host}{p.observedPort?":"+p.observedPort:""}{p.normalizedPath}</code>
        <span className="text-xs">5xx {count(p.failures)} 次 / 已知状态 {count(p.known)} 次</span>
      </div>)}
    </div>}
    <p className={muted}>{row.apis} 个 API · 关联资源{row.resourceState==="资源异常"?"异常":row.resourceState} · {row.alerts} 条资源告警 · {row.risks} 条待处置风险</p>
  </div>;
}

function HealthSummary({data, onOpen}: {data: HealthPage; onOpen: Actions["onOpen"]}) {
  const {traffic, counts} = data;
  const urgent = counts["需处理"];
  const missing = counts["数据不足"];
  const headline = !counts["全部业务"] ? "接入第一个业务系统" : urgent ? `${urgent} 个业务需要处理`
    : missing ? `${missing} 个业务数据不足` : "全部业务监控正常";
  const metrics = [
    {label: `${minutes} 分钟请求`, value: traffic.requests ? count(traffic.requests) : "—"},
    {label: "5xx 占比", value: percent(traffic.rate)},
    {label: "已关联 API", value: count(traffic.apis)},
  ];
  return (
    <div className="relative isolate overflow-hidden">
      <div className="absolute inset-0 -z-10 bg-[radial-gradient(ellipse_at_top_right,rgba(14,165,233,0.09),transparent_65%)]"/>
      <WorkbenchSignal/>
      <div className="relative px-5 pb-6 sm:w-3/5 sm:p-7 xl:p-8">
        <div className="flex items-center gap-2 text-xs font-medium text-cyan-700 dark:text-cyan-400">
          <Activity size={16}/>业务运行概览
        </div>
        <h2 className="mt-3 text-2xl font-semibold tracking-tight sm:text-3xl">
          {headline}
        </h2>
        {counts["全部业务"] ? (
          <dl className="mt-6 flex flex-wrap gap-x-6 gap-y-3 xl:gap-x-10">
            {metrics.map(metric=><div key={metric.label}>
              <dt className={muted}>{metric.label}</dt>
              <dd className="mt-1 break-all text-lg font-semibold tracking-tight xl:text-2xl">{metric.value}</dd>
            </div>)}
          </dl>
        ) : <>
          <p className="mt-2 max-w-md text-sm leading-6 text-slate-600 dark:text-slate-400">
            关联 API 和 HTTP(S) 检查，集中查看请求量、错误率和服务可用性。
          </p>
          <button type="button" onClick={()=>onOpen("")}
            className="mt-5 inline-flex items-center gap-2 rounded-lg bg-slate-900 px-4 py-2 text-sm font-medium text-white hover:bg-slate-700 dark:bg-slate-100 dark:text-slate-950 dark:hover:bg-slate-300">
            前往业务系统<ArrowRight size={16}/>
          </button>
        </>}
      </div>
    </div>
  );
}

const shortcuts = [
  {id:"agents", label:"Agent 管理", description:"安装探针，发现日志源", icon:Radio},
  {id:"monitors", label:"服务与 SNMP", description:"添加服务可用性检查", icon:HeartPulse},
  {id:"topology", label:"业务拓扑", description:"查看业务与资源的依赖关系", icon:Workflow},
] as const;

export function BusinessHealthTab({onOpen,onIncidents,onNavigateTab,sample}:Actions & {sample?: BusinessHealth; onNavigateTab:(tab:NavTabId)=>void}) {
  const [data,setData] = useState<HealthPage>();
  const snapshot = useRef(0);
  const refreshAt = useRef(0);
  const [loaded,setLoaded] = useState("");
  const [error,setError] = useState(false);
  const [version,refresh] = useState(0);
  const [filter,setFilter] = useState<string>("全部业务");
  const [query,search] = useState("");
  const [expanded,expand] = useState("");
  const [page,turn] = useState(1);
  const [size,resize] = useState(10);
  const request = new URLSearchParams({health:"1", view:"list", filter, q:query.trim(), page:String(page), pageSize:String(size)}).toString();
  useEffect(()=>{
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
  },[version,request,page,query,sample,size,filter]);

  const hasSystems = !!data?.counts["全部业务"];
  const ready = loaded === request;
  return <section className="min-w-0 space-y-4 text-sm tabular-nums">
    <div className="flex flex-wrap items-center justify-between gap-2">
      <h2 className="text-base font-semibold">业务健康状态</h2>
      <div className={"flex items-center gap-3 "+muted}>
        {data && <span>
          <span className="hidden sm:inline">{error?"上次更新":"更新于"} </span>
          {new Date(data.at).toLocaleTimeString("zh-CN")}
          <span className="hidden sm:inline"> · 每分钟刷新</span>
        </span>}
        <button className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 bg-white px-3 py-1.5 font-medium text-slate-700 hover:bg-slate-100 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200 dark:hover:bg-slate-800" onClick={()=>{snapshot.current=0;refresh(n=>n+1);}}>
          <RefreshCw size={14}/>刷新
        </button>
      </div>
    </div>
    {error && <p role="alert" className="text-rose-600 dark:text-rose-300">业务指标读取失败，{data?"当前显示上次结果。":"请刷新重试。"}</p>}
    {!data && !error && <div role="status" className={panel+" flex h-56 items-center justify-center motion-safe:animate-pulse "+muted}>正在读取业务指标…</div>}
    {data && <div className={panel+" overflow-hidden"}>
      <HealthSummary data={data} onOpen={onOpen}/>
      {hasSystems && <div className="grid grid-cols-2 gap-px border-t border-slate-200 bg-slate-200 dark:border-slate-800 dark:bg-slate-800 md:grid-cols-4">
        {filters.map(({name,icon:Icon,color})=>{
          const value = data.counts[name];
          return <button key={name} aria-pressed={filter===name}
            onClick={()=>{setFilter(name);turn(1);expand("");}}
            className="flex flex-wrap items-center gap-x-2 gap-y-1 bg-white px-4 py-4 text-left text-slate-600 transition-colors hover:bg-slate-50 aria-pressed:bg-cyan-50 aria-pressed:text-cyan-800 aria-pressed:shadow-[inset_0_-2px_#06b6d4] dark:bg-slate-900 dark:text-slate-300 dark:hover:bg-slate-800 dark:aria-pressed:bg-cyan-950 dark:aria-pressed:text-cyan-300 xl:px-6">
            <Icon className={color} size={17}/><span>{name}</span>
            <strong className="ml-auto text-xl font-semibold">{count(value)}</strong>
          </button>;
        })}
      </div>}
    </div>}
    {data && !hasSystems && <section>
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
    {data && hasSystems && <>
      <div className={panel+" overflow-hidden"}>
        <div className="flex flex-wrap items-center justify-between gap-3 p-4">
          <div><h2 className="font-semibold">{filter}</h2>
            <p className={muted+" mt-1"}>按异常类型、业务重要性和失败请求数排序。展开查看异常接口和监控详情。</p>
          </div>
          <Input aria-label="搜索业务或负责人" className="w-full sm:w-56" placeholder="搜索业务或负责人" value={query} maxLength={200}
            onChange={e=>{search(e.target.value);turn(1);expand("");}}/>
        </div>
        {!ready && !error && <p className="p-6 text-center" role="status">正在加载业务…</p>}
        {ready && !data.systems.length && <p className="p-6 text-center">没有符合条件的业务</p>}
        {ready && data.systems.map(row=>{
          const {id,state,importance,environment,owner,current:c} = row;
          const open = expanded===id;
          return <article key={id} className="border-t border-slate-200 dark:border-slate-800">
            <button aria-expanded={open} onClick={()=>expand(open?"":id)}
              className="grid w-full grid-cols-1 items-center gap-4 p-4 text-left hover:bg-slate-50 xl:grid-cols-3 dark:hover:bg-slate-800/50">
              <span className="flex min-w-0 items-center justify-between gap-3">
                <span className="min-w-0"><strong className="block break-all">{row.name}</strong>
                  <span className={muted+" mt-1 block break-all"}>{importance} · {environment} · {owner||"未指定负责人"}</span>
                  {state==="数据不足" && <span className={muted+" mt-1 block leading-5"}>{row.reasons.join(" · ")}</span>}
                </span>
                <span className={"shrink-0 rounded-full px-2.5 py-1 text-xs "+tone[state]}>{state}</span>
              </span>
              <span className="flex items-center gap-2 xl:col-span-2">
                <span className="grid flex-1 grid-cols-2 gap-3 sm:grid-cols-4">
                  <span><span className={muted}>{minutes} 分钟请求</span><strong className="mt-1 block">{c.requests?count(c.requests):"—"}</strong></span>
                  <span><span className={muted}>5xx 占比</span>
                    <span className="mt-1 block"><strong className={row.abnormalWindows?"text-rose-700 dark:text-rose-300":""}>{percent(c.rate)}</strong>
                      {!!c.known && <span className={muted}> · {count(c.failures)} 次</span>}</span>
                  </span>
                  <span><span className={muted}>24h 可用率</span><strong className="mt-1 block">{percent(row.availability)}</strong></span>
                  <span><span className={muted}>24h 检查耗时</span><strong className="mt-1 block">{row.checkMs===null?"—":count(row.checkMs)+" ms"}</strong></span>
                </span>
                <ChevronDown size={16} className={open?"rotate-180":""}/>
              </span>
            </button>
            {open && <Details row={row} onOpen={onOpen} onIncidents={onIncidents}/>}
          </article>;
        })}
        <Pagination className="px-4" page={data.pagination.page} total={data.pagination.total} pageSize={size} onPageChange={n=>{turn(n);expand("");}}
          onPageSizeChange={n=>{resize(n);turn(1);}}/>
      </div>
      <details className={muted+" leading-6"}>
        <summary className="cursor-pointer">统计口径与异常判定</summary>
        <p>仅统计已归属且进入行为分析的实时 API 请求。每 {minutes} 分钟至少 {thresholds.known} 条已知状态码、{thresholds.failures} 次 5xx，且 5xx 占比达到 {thresholds.rate}% 或较前一窗口上升至少 {thresholds.increase} 个百分点时提示异常。比较时前窗也需满足样本量。最多回看 {windowCount} 个窗口。</p>
        <p>可用率和平均检查耗时取自启用的 HTTP(S) 检查，耗时仅计成功样本。资源异常需另行确认业务影响。缺少观测时显示“—”。</p>
      </details>
    </>}
  </section>;
}
