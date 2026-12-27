"use client";

import {SourceBlock} from "./SourceBlock";
import { samePageScope } from "@/lib/pagination";
import dynamic from "next/dynamic";
import { Fragment, useEffect, useState } from "react";
import { ChevronDown, Clock3, FileSearch, Layers3, ShieldAlert, ShieldCheck, ShieldQuestion } from "lucide-react";
import {AttackTraceDrawer,basis} from "./AttackTraceDrawer";
import { Select } from "./ui/Select";
import { DataTable } from "./ui/DataTable";
import { DatePicker } from "./ui/DatePicker";
import { MethodBadge } from "./ui/MethodBadge";
import { Pagination, PageViewport } from "@/components/ui/Pagination";
import { apiFetch, formatDateTime, type NavTabId } from "@/lib/ui-types";

const FactsTab = dynamic(() => import("./FactsTab").then(m => m.FactsTab), {
  loading: () => <p role="status" className="py-8 text-center text-sm text-slate-500">正在加载接口攻击尝试汇总…</p>,
});

interface AttackGroup {
  webSource?:import("@/lib/review").WebSource;
  assetId: string;
  host: string;
  ruleCode: string;
  observedPort: number;
  sourceKey: string;
  imageDenied: boolean;
  sourceIp:string|null;
  sourceBasis:string;
  location?:string;
  bucket: string;
  requests: number;
  paths: number;
  attempts: number;
  blocked: number;
  impacts: number;
}

interface AttackEvent {
  id: string;
  occurredAt: string;
  method: string;
  normalizedPath: string;
  httpStatus: number;
  outcome: keyof typeof outcomes;
  reason: string;
  coverage: string;
  blocked: boolean;
  sourceKind: string;
  decisionVersion: number;
}

type Page<T> = { items: T[]; total?: number; start?:string;end?:string;step?:number };
type Actions={onFact:(id:string)=>void;onIncident:(id:string)=>void;onNavigateTab?:(tab:NavTabId)=>void};
type View="records"|"attempts"|"sources"|"targets";
type Focus={kind:"source"|"target";id:string;label:string};
type Summary=Pick<AttackGroup,"requests"|"paths"|"blocked"|"impacts"|"attempts"|"host"|"observedPort"|"sourceIp"|"sourceBasis"|"location"> & {
  key:string;first:string;last:string;peers:number;clients:number;isp?:string;asn?:number;
};
const ruleNames:Record<string,string>={
  PATH_TRAVERSAL_OR_LFI:"路径穿越与文件读取",CMD_INJECTION_OR_SSRF:"命令注入 / SSRF",
  WEAK_PASSWORD_LOGIN:"弱口令尝试", SQLI_ATTACK_DETECTED:"SQL 注入",XSS_ATTACK_DETECTED:"跨站脚本",
};
const sourceName=(key:string)=>!key || key==="unknown"?"来源未知":key.includes(".")||key.includes(":")?key:"标识 "+key.slice(0,8);
const targetName=(row:{host:string;observedPort:number})=>row.host+(row.observedPort?":"+row.observedPort:"");
const action="text-xs font-medium text-cyan-700 hover:underline dark:text-cyan-300";
const tab="rounded-lg px-3 py-2 text-xs font-medium hover:bg-slate-400/10 aria-pressed:bg-cyan-700 aria-pressed:text-white";
const muted="mt-1 text-xs leading-5 text-slate-500 dark:text-slate-400";

const detailPageSize = 10;
const outcomeLabels: Record<string, string> = { attempt: "未见成功证据", blocked: "已拦截", impact: "已证实影响" };
const reasonLabels: Record<string, string> = {
  request_signal:"请求命中攻击特征，未确认影响",
  no_impact_evidence: "请求命中路径穿越特征",
  legacy_evidence_insufficient: "历史证据不足",
  file_disclosed: "响应内容与请求目标文件相符",
  image_url_denied: "图片服务明确拒绝了目标地址",
  gateway_denied: "网关记录了同一请求的拒绝动作",
  unauthorized_read: "后端审计确认越权读取",
};
const coverageLabels: Record<string, string> = {
  full: "已检查响应正文", missing: "无可检查的响应正文", truncated: "响应正文截断",
  unknown: "正文覆盖未知", historical_snippet: "历史脱敏响应摘要",
};
const sourceLabels: Record<string, string> = { agent: "采集 Agent", har: "HAR 导入", history: "历史记录" };

function useAttackPage<T>(query: string) {
  const [result, setResult] = useState<{ query: string; page?: Page<T>; error?: string; loading?: boolean } | null>(null);
  useEffect(() => {
    if(!query) return;
    const abort = new AbortController();
    void apiFetch<Page<T>>(`/api/v1/attack-events?${query}`, { signal: abort.signal })
      .then((page) => { if (!abort.signal.aborted) setResult({ query, page }); })
      .catch((error: Error) => { if (!abort.signal.aborted) setResult({ query, error: error.message }); });
    return () => abort.abort();
  }, [query]);
  if (!query || !result || !samePageScope(result.query, query)) return null;
  if (result.query === query || !result.page) return result;
  return {query, page: {...result.page, items: []}, loading: true};
}

const outcomes = {
  impact: { icon: ShieldAlert, style: "border-rose-200 bg-rose-50 text-rose-700 dark:border-rose-500/30 dark:bg-rose-500/10 dark:text-rose-300" },
  blocked: { icon: ShieldCheck, style: "border-emerald-200 bg-emerald-50 text-emerald-700 dark:border-emerald-500/30 dark:bg-emerald-500/10 dark:text-emerald-300" },
  attempt: { icon: ShieldQuestion, style: "border-amber-200 bg-amber-50 text-amber-800 dark:border-amber-500/30 dark:bg-amber-500/10 dark:text-amber-300" },
};

function Outcome({ type, count }: { type: keyof typeof outcomes; count?: number }) {
  if (count === 0) return null;
  const { icon: Icon, style } = outcomes[type];
  return <span className={"inline-flex items-center gap-1 whitespace-nowrap rounded-md border px-2 py-1 text-xs font-medium tabular-nums " + style}>
    <Icon size={14} />{outcomeLabels[type]} {count}
  </span>;
}

function EventDetails({group,inspect,period}:{group:AttackGroup;period:string;inspect:(event:AttackEvent)=>void}) {
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(detailPageSize);
  const result = useAttackPage<AttackEvent>(new URLSearchParams({
    ...Object.fromEntries(new URLSearchParams(period)), sourceIp: group.sourceIp ?? "",
    assetId: group.assetId, ruleCode: group.ruleCode, bucket: group.bucket, sourceKey: group.sourceKey,
    observedPort: String(group.observedPort), page: String(page), pageSize: String(pageSize),
  }).toString());
  if (!result) return <p role="status" className="p-3">正在加载证据…</p>;
  if (result.error) return <p role="alert" className="p-3 text-red-600 dark:text-red-300">{result.error}</p>;
  return (
    <div className="px-1 sm:px-3">
      <PageViewport compact page={page} pageSize={pageSize} total={group.requests} loading={result.loading}>
        <ul className="divide-y divide-slate-200 dark:divide-slate-800">
        {result.page?.items.map(event => (
          <li className="grid items-start gap-2 py-3 text-xs sm:grid-cols-[auto_minmax(0,1fr)] sm:gap-5" key={event.id}>
            <time className="inline-flex items-center gap-1.5 py-1 font-mono text-slate-500 dark:text-slate-400" dateTime={event.occurredAt}>
              <Clock3 size={14} />{new Date(event.occurredAt).toTimeString().slice(0, 8)}
            </time>
            <div>
              <div className="flex flex-wrap items-center gap-2">
                <MethodBadge method={event.method} />
                <code className="min-w-0 break-all text-sm">{event.normalizedPath}</code>
                <code className="rounded bg-slate-200/70 px-1.5 py-1 dark:bg-slate-800">HTTP {event.httpStatus}</code>
                <Outcome type={event.outcome} />
                <button className={action+" px-1 py-2 sm:ml-auto"} onClick={()=>inspect(event)}>查看链路 →</button>
                {event.blocked && event.outcome !== "blocked" && <span>另有拦截证据</span>}
              </div>
              <p className="mt-1.5 flex flex-wrap gap-x-3 gap-y-1 leading-5 text-slate-500 dark:text-slate-400">
                <span className="text-slate-700 dark:text-slate-200">{reasonLabels[event.reason]}</span>
                <span>{coverageLabels[event.coverage]} · {sourceLabels[event.sourceKind]} · 判定版本 {event.decisionVersion}</span>
              </p>
            </div>
          </li>
        ))}
      </ul>
      </PageViewport>
      {group.requests > detailPageSize && <Pagination label="事件明细分页" compact page={page} pageSize={pageSize} total={group.requests}
        onPageChange={setPage} onPageSizeChange={setPageSize}/>}
    </div>
  );
}

function Trend({query}:{query:string}) {
  const result=useAttackPage<{at:string;requests:number}>(query+"&view=trend");
  const data=result?.page;
  if (!data?.start || !data.end || !data.step) return result?.error ? <p role="alert">趋势读取失败</p> : null;
  const start=Date.parse(data.start),step=data.step;
  const points=new Map(data.items.map(p=>[Date.parse(p.at),p.requests]));
  const values=Array.from({length:Math.ceil((Date.parse(data.end)-start)/step)},(_,i)=>points.get(start+i*step)??0);
  const max=Math.max(...values,1);
  return <div className="mb-4 rounded-lg bg-slate-50 p-3 dark:bg-slate-950/60">
    <div className="flex items-center justify-between text-xs"><strong>攻击记录趋势</strong><span>{step===3600000?"每小时":"每日"} · 合计 {values.reduce((a,b)=>a+b,0)} 条</span></div>
    <div className="mt-3 flex h-14 items-end gap-1" role="img" aria-label={"分时段记录数 "+values.join("、")}>
      {values.map((v,i)=><div className="flex h-full flex-1 items-end" key={i} title={formatDateTime(new Date(start+i*step).toISOString())+" 起 · "+v+" 条"}>
        <div className={v?"w-full rounded-t-sm bg-cyan-600 dark:bg-cyan-500":"w-full bg-slate-300 dark:bg-slate-700"}
          style={{height:v?Math.max(v/max*100,5)+"%":2}}/>
      </div>)}
    </div>
    <div className={muted+" flex justify-between"}><span>{formatDateTime(data.start).slice(0,16)}</span><span>{formatDateTime(data.end).slice(0,16)}</span></div>
  </div>;
}

function Analysis({view,query,focus,page,pageSize,setPage,setPageSize}:{
  view:"sources"|"targets";query:string;focus:(value:Focus)=>void;page:number;pageSize:number;
  setPage:(n:number)=>void;setPageSize:(n:number)=>void;
}) {
  const sources=view==="sources";
  const res=useAttackPage<Summary>(query+"&view="+view);
  const rows=res?.page?.items;
  return <>
    <DataTable pagination={{fill:true,page,pageSize,total:res?.page?.total??0}} label={sources?"来源分析":"目标分析"} header={<>
      <th>{sources?"来源 / 归属地":"目标 / 访问端口"}</th><th>首次 / 最近出现</th>
      <th>关联{sources?"目标":"来源"} / 路径</th><th>记录 / UA</th><th>判定结果</th><th>追溯</th>
    </>}>
      {!rows?.length && <tr><td colSpan={6} className="py-6 text-center">{res?.error||(!res||res.loading?"正在加载…":"暂无记录")}</td></tr>}
      {rows?.map(row=>{
        const label=sources?sourceName(row.key):targetName(row);
        const open=()=>focus({kind:sources?"source":"target",id:row.key,label});
        return <tr key={row.key}>
          <td><button className={action+" break-all text-left font-mono text-sm"} onClick={open}>{label}</button>
            {sources && <p className={muted}>{[basis(row.sourceBasis),row.location,row.isp,row.asn?"AS"+row.asn:""].filter(Boolean).join(" · ")}</p>}
          </td>
          <td className="whitespace-nowrap text-xs">{formatDateTime(row.first)}<p className={muted}>{formatDateTime(row.last)}</p></td>
          <td>{row.peers} / {row.paths}</td><td>{row.requests} / {row.clients||"—"}</td>
          <td><div className="flex flex-wrap gap-1"><Outcome type="impact" count={row.impacts}/><Outcome type="blocked" count={row.blocked}/><Outcome type="attempt" count={row.attempts}/></div></td>
          <td><button className={action+" whitespace-nowrap"} onClick={open}>查看记录</button></td>
        </tr>;
      })}
    </DataTable>
    <Pagination page={page} total={res?.page?.total??0} pageSize={pageSize} onPageChange={setPage} onPageSizeChange={setPageSize}/>
  </>;
}

export function AttackEventsTab({onReview,onFact,onIncident,onNavigateTab,initialImpact,initialView="records"}:Actions & {initialImpact?:boolean;initialView?:View;onReview?:(q:string,host?:boolean)=>void}) {
  const [origin,setOrigin]=useState("primary");
  const [outcome,setOutcome]=useState(initialImpact?"impact":"");
  const [view,setView]=useState<View>(initialView);
  const [selected,select]=useState<{group:AttackGroup;event:AttackEvent}|null>(null);
  const [focus,setFocus]=useState<Focus>();
  const [days,setDays]=useState(initialImpact?1:7);
  const [until,setUntil]=useState(()=>Date.now());
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(20);
  const [day, setDay] = useState("");
  const [opened, setOpened] = useState<string | null>(null);
  const query = new URLSearchParams();
  function reset(){setOpened(null);select(null);setPage(1);setUntil(Date.now());}
  function drill(value:Focus){reset();setFocus(value);setView("records");}
  query.set("origin",origin);
  if (outcome) query.set("outcome",outcome);
  if (focus) query.set(focus.kind,focus.id);
  if (day) {
    const start = new Date(`${day}T00:00:00`);
    if (Number.isFinite(start.getTime())) {
      const end = new Date(start);
      end.setDate(end.getDate() + 1);
      query.set("from", start.toISOString());
      query.set("to", end.toISOString());
    }
  }
  if (!day) {
    query.set("from",new Date(until-days*86400000).toISOString());
    query.set("to",new Date(until).toISOString());
  }
  const period=query.toString();
  query.set("page",String(page));query.set("pageSize",String(pageSize));
  const result = useAttackPage<AttackGroup>(view==="records"?query.toString():"");
  useEffect(() => { if (page > 1 && !result?.loading && result?.page?.items.length === 0) setPage(1); }, [page, result]);
  return (
    <section aria-label="攻击事件" className="flex h-full min-h-0 flex-1 flex-col rounded-xl border border-slate-200 bg-white px-3 shadow-sm dark:border-slate-800 dark:bg-slate-900">
      <div className="flex shrink-0 flex-wrap items-center justify-between gap-2 py-3">
        <div className="flex flex-wrap items-center gap-1">
          <Layers3 size={17} className="mr-1 hidden text-cyan-600 sm:block dark:text-cyan-400"/>
          {(["records","attempts","sources","targets"] as const).map((key,i)=><button key={key} className={tab} aria-pressed={view===key}
            onClick={()=>{reset();setFocus(undefined);setView(key);}}>{["全部记录","按接口汇总","来源分析","站点与入口"][i]}</button>)}
          <button className={tab} onClick={()=>onReview?.("",true)}>主机风险</button>
          {focus&&<button className={tab} onClick={()=>onReview?.(focus.kind==="source"?focus.id:focus.label)}>查看关联风险 →</button>}
        </div>
        {view!=="attempts" && <div className="flex flex-wrap items-center gap-1">
          {[1,7,30].map(n=><button key={n} className={tab} aria-pressed={!day&&days===n} onClick={()=>{reset();setDay("");setDays(n);}}>{n===1?"24 小时":n+" 天"}</button>)}
          <DatePicker label="筛选日期" value={day} placeholder="指定日期" resetLabel="清除日期"
            onChange={value=>{setDay(value);reset();}}/>
        </div>}
      </div>
      {view==="attempts" ? <div className="flex min-h-0 flex-1 flex-col pt-1 pb-3">
        <FactsTab attemptsOnly onIncident={onIncident} onNavigateTab={onNavigateTab} />
      </div> : <div className="flex min-h-0 flex-1 flex-col overflow-y-auto">
      <div className="mb-3 flex shrink-0 flex-wrap items-center gap-1" aria-label="按判定结果筛选">
        <Select size="sm" ariaLabel="攻击来源范围" value={origin} className="mr-2 w-40"
          options={[{value:"primary",label:"排除本机与代理",description:"仍展示已证实影响和已还原的客户端"},
            {value:"local",label:"本机与代理",description:"回环、本机或登记的中转地址，需核实来源"},
            {value:"all",label:"全部来源"}]}
          onChange={value=>{reset();setFocus(undefined);setOrigin(value);}}/>
        {Object.entries({"":"全部结果",...outcomeLabels}).map(([value,label])=>
          <button key={value} className={tab} aria-pressed={outcome===value} onClick={()=>{reset();setOutcome(value);}}>{label}</button>)}
      </div>
      {origin==="local" && <p className={muted+" mb-3"}>这里显示本机或中转地址。请结合访问链路核实原始来源，不能仅凭地址判断重复或误报。</p>}
      {focus && <div className="mb-3 flex flex-wrap items-center gap-2 text-xs">
        <span className="break-all rounded-md bg-cyan-500/10 px-3 py-2">{focus.kind==="source"?"来源":"目标"} · {focus.label}</span>
        <button className={action} onClick={()=>{reset();setView(focus.kind==="source"?"sources":"targets");setFocus(undefined);}}>返回{focus.kind==="source"?"来源":"目标"}分析</button>
        <button className={action} onClick={()=>{reset();setFocus(undefined);}}>清除筛选</button>
      </div>}
      {(focus || view!=="records") && <Trend query={period}/>}
      {view!=="records" ? <Analysis view={view} query={query.toString()} page={page} pageSize={pageSize} focus={drill}
        setPage={setPage} setPageSize={n=>{setPageSize(n);setPage(1);}}/> : <>
      <div className="attack-list flex min-h-40 flex-1 flex-col">
        <DataTable pagination={{fill:true,page,pageSize,total:result?.page?.total??0}} label="攻击事件列表" header={<>
          <th>攻击类型</th><th>来源 → 目标</th><th>时间窗口</th>
          <th>请求 / 路径</th><th>判定结果</th><th className="text-right">明细</th>
        </>}>
          {(!result || result.loading) && <tr><td colSpan={6}><p className="py-8 text-center text-slate-500" role="status">正在加载攻击事件…</p></td></tr>}
          {result?.error && <tr><td colSpan={6}><p role="alert" className="py-8 text-center text-rose-600 dark:text-rose-300">{result.error}</p></td></tr>}
          {!result?.loading && result?.page?.items.length === 0 && <tr><td colSpan={6}>
            <p className="flex flex-col items-center gap-2 py-10 text-slate-500 dark:text-slate-400"><FileSearch size={24} />此时间范围暂无攻击事件</p>
          </td></tr>}
          {result?.page?.items.map(group => {
            const key = [group.assetId, group.observedPort, group.bucket, group.ruleCode, group.sourceKey, group.sourceIp].join(":");
            const expanded = opened === key;
            const title=group.imageDenied?"云元数据 SSRF 探测":ruleNames[group.ruleCode]??group.ruleCode;
            const start = formatDateTime(group.bucket);
            const end = formatDateTime(new Date(Date.parse(group.bucket) + 300_000).toISOString());
            return <Fragment key={key}>
              <tr onClick={() => setOpened(expanded ? null : key)}
                className={"attack-row cursor-pointer transition-colors " + (expanded ? "bg-cyan-50/70 dark:bg-cyan-400/[0.07]" : "")}>
                <td className="font-semibold text-slate-900 dark:text-slate-100">{title}</td>
                <td className="break-all">
                  <button className={action+" font-mono"} onClick={e=>{e.stopPropagation();drill({kind:"source",id:group.sourceIp||group.sourceKey||"unknown",label:sourceName(group.sourceIp||group.sourceKey)});}}>
                    {sourceName(group.sourceIp||group.sourceKey)}
                  </button>
                  {group.webSource&&<SourceBlock source={group.webSource} reason={title+" · "+group.host}/>}
                  {group.sourceIp && <p className={muted}>{basis(group.sourceBasis)} · {group.location}</p>}
                  <button className="mt-1 block break-all text-left font-mono text-[13px] hover:underline" onClick={e=>{e.stopPropagation();drill({kind:"target",id:group.assetId+":"+group.observedPort,label:targetName(group)});}}>→ {targetName(group)}</button>
                  <button className={action+" mt-1"} onClick={e=>{e.stopPropagation();onReview?.(group.sourceIp||group.host)}}>关联风险 →</button>
                </td>
                <td className="tabular-nums">
                  <time dateTime={group.bucket} className="whitespace-nowrap text-[13px]">{start.slice(0, 10)}</time>
                  <span className="mt-1 block whitespace-nowrap text-xs text-slate-500 dark:text-slate-400">{start.slice(11)} – {end.slice(11)}</span>
                </td>
                <td className="tabular-nums">
                  <span className="whitespace-nowrap text-[13px]">{group.requests} 次请求</span>
                  <span className="mt-1 block whitespace-nowrap text-xs text-slate-500 dark:text-slate-400">{group.paths} 条路径</span>
                </td>
                <td><div className="flex flex-wrap gap-1.5">
                  <Outcome type="impact" count={group.impacts} />
                  <Outcome type="blocked" count={group.blocked} />
                  <Outcome type="attempt" count={group.attempts} />
                </div></td>
                <td className="text-right">
                  <button type="button" aria-expanded={expanded} aria-label={(expanded ? "收起" : "展开") + title + "明细 " + group.host + " " + start}
                    className="inline-flex h-8 w-8 items-center justify-center rounded-lg text-slate-500 hover:bg-cyan-100 hover:text-cyan-700 focus-visible:outline-cyan-500 dark:text-slate-400 dark:hover:bg-cyan-950 dark:hover:text-cyan-300">
                    <ChevronDown size={17} className={expanded ? "rotate-180 text-cyan-600 dark:text-cyan-400" : ""} />
                  </button>
                </td>
              </tr>
              {expanded && <tr className="bg-slate-50 dark:bg-slate-950/60"><td colSpan={6}><EventDetails period={period} group={group} inspect={event=>select({group,event})} /></td></tr>}
            </Fragment>;
          })}
        </DataTable>
      </div>
      <Pagination className="border-t-0" label="攻击事件分页" page={page} pageSize={pageSize} total={result?.page?.total ?? 0}
        onPageChange={next=>{setPage(next);setOpened(null);}} onPageSizeChange={size=>{setPageSize(size);setOpened(null);}}/>
      </>}
      </div>}
      {selected && <AttackTraceDrawer id={selected.event.id} title={selected.event.reason==="image_url_denied"?"云元数据 SSRF 探测":ruleNames[selected.group.ruleCode]} time={selected.event.occurredAt}
        host={targetName(selected.group)} rule={selected.group.ruleCode} method={selected.event.method} path={selected.event.normalizedPath}
        status={selected.event.httpStatus} sourceKind={sourceLabels[selected.event.sourceKind]} reason={reasonLabels[selected.event.reason]}
        result={outcomeLabels[selected.event.outcome]} coverage={coverageLabels[selected.event.coverage]}
        source={()=>drill({kind:"source",id:selected.group.sourceIp||selected.group.sourceKey||"unknown",label:sourceName(selected.group.sourceIp||selected.group.sourceKey)})}
        target={()=>drill({kind:"target",id:selected.group.assetId+":"+selected.group.observedPort,label:targetName(selected.group)})}
        onFact={onFact} onIncident={onIncident} close={()=>select(null)} />}
    </section>
  );
}
