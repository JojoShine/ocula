"use client";

import { samePageScope } from "@/lib/pagination";
import { useEffect, useState } from "react";
import { MapPin, Search } from "lucide-react";
import { Select } from "@/components/ui/Select";
import { Input } from "@/components/ui/Input";
import { MethodBadge } from "@/components/ui/MethodBadge";
import { Pagination, PageViewport, usePageData } from "@/components/ui/Pagination";
import { apiFetch, formatDateTime, formatTraffic } from "@/lib/ui-types";
import { BEHAVIOR_RULES } from "@/lib/behavior-rules";

type Endpoint = { id: string; host: string; method: string; normalizedPath: string; observedPort: number; requests: number; anomalies: number; sensitive?:number; total: number };
type Rank = { name: string; count: number; location?: string };
type Detail = {
  nodes?:{name:string;port:number;backendPorts?:number[];mappedPort?:number;requests:number;bytes:number;errors:number;anomalies:number}[];
  requests: number; actorCount: number; bytes: number; sensitive: number; distinct: number; incomplete: boolean;
  mature: boolean; current: number; ref: { median: number; days: number; samples: number } | null;
  trend: { time: number; requests: number; median: number | null; abnormal: boolean }[];
  events: { time: string;ip?:string|null;actor?:string|null; reason: string; code: string; factId?: string }[];
  ips: Rank[]; actors: Rank[];
};

const panel = "rounded-xl border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900";
const muted = "text-xs text-slate-500 dark:text-slate-400";
const accent = "text-cyan-700 dark:text-cyan-300";

export type BehaviorSample = {
  list: (query: URLSearchParams) => {endpoints: Endpoint[]};
  detail: (query: URLSearchParams) => Detail;
};

function useBehavior<T>(query: string, sample?: (query: URLSearchParams) => T) {
  const [state, set] = useState<{ query: string; data?: T; error?: string }>();
  useEffect(() => {
    if (sample) { set({query, data: sample(new URLSearchParams(query))}); return; }
    const controller = new AbortController();
    apiFetch<T>("/api/v1/behavior?" + query, { signal: controller.signal })
      .then(data => { if (!controller.signal.aborted) set({ query, data }); })
      .catch(() => { if (!controller.signal.aborted) set({ query, error: "读取行为统计失败" }); });
    return () => controller.abort();
  }, [query, sample]);
  return state && samePageScope(state.query,query) ? state : undefined;
}

function Range({ days, change }: { days: number; change: (n: number) => void }) {
  return <div className="inline-flex gap-1 rounded-lg bg-slate-100 p-1 text-xs font-medium dark:bg-slate-800/70">{[1, 7, 30].map(n =>
    <button key={n} aria-pressed={days === n} onClick={() => change(n)}
      className={`rounded-md px-3 py-1.5 ${days === n ? "bg-cyan-700 text-white" : "text-slate-600 hover:bg-white dark:text-slate-300 dark:hover:bg-slate-700"}`}>
      {n === 1 ? "24 小时" : n + " 天"}
    </button>)}</div>;
}

function Ranking({ title, rows }: { title: string; rows: Rank[] }) {
  return <div className="min-w-0 space-y-4">
    <h4 className="font-semibold">{title} · 前 10</h4>
    {!rows.length ? <p className={muted}>暂无记录</p> : (
      <ol className="space-y-4 font-mono text-xs leading-5">
        {rows.map(row => (
          <li key={row.name} className="space-y-2">
            <div className="flex justify-between gap-3">
              <div className="min-w-0">
                <div className={row.location ? "break-all" : "truncate"} title={row.name}>{row.name}</div>
                {row.location && <div className={muted + " mt-1.5 flex items-start gap-1 font-sans leading-5"} title="IP 归属地仅供参考">
                  <MapPin aria-hidden="true" className="mt-1 size-3 shrink-0" />{row.location}
                </div>}
              </div>
              <strong>{row.count}</strong>
            </div>
            <div className="h-1 overflow-hidden rounded-full bg-slate-100 dark:bg-slate-800">
              <div className="h-full rounded-full bg-cyan-500/70" style={{ width: 100 * row.count / Math.max(1,rows[0].count) + "%" }} />
            </div>
          </li>
        ))}
      </ol>
    )}
  </div>;
}

function address(e: Endpoint) {
  return e.host + (e.observedPort ? ":" + e.observedPort : "");
}

export function BehaviorDetail({ endpointId, endpoint, range, onSelectFact, sample, usage="business" }: { usage?:string; sample?: BehaviorSample; endpointId: string; endpoint?: Endpoint; range?: number; onSelectFact?: (id: string) => void }) {
  const [local, setLocal] = useState(1);
  const days = range ?? local;
  const health=usage==="health";
  const state = useBehavior<Detail>(`endpointId=${encodeURIComponent(endpointId)}&days=${days}&usage=${usage}`, sample?.detail);
  const d = state?.data;
  if (!d) return <p role="status" className={panel + " flex-1 p-5 " + muted}>{state?.error || "读取访问统计中…"}</p>;
  const latest=d.events[0];
  const rule=BEHAVIOR_RULES.find(r=>r.code===latest?.code);
  const max = Math.max(1, ...d.trend.flatMap(t => [t.requests, t.median || 0]));
  const stamp = (ms: number) => new Date(ms).toLocaleString("zh-CN", { timeZone: "Asia/Shanghai", month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit" });
  return <section className={panel + " min-w-0 space-y-4 p-4 text-sm sm:p-5"}>
    {endpoint && (
      <header className="space-y-2 border-b border-slate-200 pb-4 dark:border-slate-800">
        <div className="flex flex-wrap items-center gap-2">
          <MethodBadge method={endpoint.method} />
          <h2 className="break-all font-mono text-base font-semibold">{endpoint.normalizedPath}</h2>
        </div>
        <div className={muted + " break-all font-mono"}>{address(endpoint)}</div>
      </header>
    )}
    {latest&&<section className="space-y-1.5 rounded-lg border border-amber-500/40 bg-amber-500/5 p-3 text-sm leading-6">
      <div className="flex flex-wrap items-center gap-x-3">
        <strong className="text-amber-800 dark:text-amber-300">{rule?.name??latest.code}</strong>
        <span className={muted}>最近触发 {formatDateTime(latest.time)}</span>
        {latest.factId&&onSelectFact&&<button className={"ml-auto font-medium "+accent} onClick={()=>onSelectFact(latest.factId!)}>查看风险事实 →</button>}
      </div>
      {(latest.ip||latest.actor)&&<p className="break-all font-mono text-xs">触发请求 · {[latest.ip,latest.actor].filter(Boolean).join(" · ")}</p>}
      <p>{latest.reason}</p>
      {rule&&<p className={muted+" leading-5"}>建议 · {rule.remediation}</p>}
    </section>}
    {!!d.nodes?.length && <details className="rounded-lg border border-slate-200 p-3 dark:border-slate-800" open={d.nodes.length>1}>
      <summary className="cursor-pointer font-medium">节点对比 · 当前时间范围</summary>
      {d.nodes.map((n,i)=><div key={i} className={"mt-3 flex flex-wrap gap-x-4 gap-y-1 "+muted}>
        <strong>{n.name} · {n.backendPorts?.length?"已观测后端 "+n.backendPorts.join(" / "):
          n.port?"观测端口 "+n.port:n.mappedPort?"映射至 "+n.mappedPort:"入口未显式指定端口"}</strong>
        <span>{n.requests} 次请求</span><span>{n.bytes.toLocaleString()} 字节</span><span>5xx {n.errors} 次</span><span>异常 {n.anomalies} 项</span>
      </div>)}
    </details>}
    <div className="flex flex-wrap items-center justify-between gap-2">
      <h3 className="font-semibold">访问趋势</h3>{!range && <Range days={days} change={setLocal} />}
      <span className={muted}>{health ? "健康检查 · 不计入用户基线" : !d.mature ? "观察期 · 未满 7 天" : !d.ref ? "同期需满 3 天、6 个有效窗口" : "已建立同期基线"}</span>
    </div>
    <div className="grid grid-cols-2 gap-3 rounded-lg bg-slate-50 p-3 sm:grid-cols-3 xl:grid-cols-5 dark:bg-slate-800/40">
      {[
        { label: "请求次数", value: d.requests },
        { label: "访问主体", value: d.actorCount },
        { label: "响应流量", value: formatTraffic(d.bytes), title: d.bytes.toLocaleString() + " 字节" },
        { label: "高敏命中", value: d.sensitive },
        { label: "去重高敏值", value: (d.incomplete ? "≥ " : "") + d.distinct.toLocaleString() },
      ].map(({ label, value, title }) => (
        <div key={label} title={title}>
          <div className={muted}>{label}</div>
          <strong className="break-words text-base tabular-nums 2xl:text-lg">{value.toLocaleString()}</strong>
        </div>
      ))}
    </div>
    {!health && <p className={accent}>最近 5 分钟可比用户请求 {d.current} 次{d.ref && ` · 近 ${d.ref.days} 天同期中位数 ${d.ref.median} 次（${d.ref.samples} 天） · ${(d.current / d.ref.median).toFixed(1)} 倍`}</p>}
    <div className={muted}>
      <div className="flex flex-wrap justify-between gap-2"><span>每 {days === 1 ? "小时" : days === 7 ? "6 小时" : "天"}请求数 · 上限 {max}</span>
        {health ? <span className={accent}>■ 健康检查</span> : <span><b className={accent}>■ 可比用户请求</b>　<b className="text-amber-600 dark:text-amber-300">━ 同期中位数</b>　<b className="text-rose-500">■ 异常</b></span>}
      </div>
      <div className="my-2 flex h-32 items-end gap-1 border-y border-slate-200 bg-slate-50 dark:border-slate-800 dark:bg-slate-950/50">
        {d.trend.map(t => <div key={t.time} className="relative flex h-full flex-1 items-end hover:bg-slate-400/15"
          title={`${stamp(t.time)} 起 · ${t.requests} 次 · 同期 ${t.median ?? "样本不足"}`}>
          <span className={`w-full rounded-t-sm ${t.abnormal ? "bg-rose-500" : "bg-cyan-500/80"}`} style={{ height: 100 * t.requests / max + "%", minHeight: t.requests ? 2 : 0 }} />
          {t.median !== null && <span className="absolute h-0.5 w-full bg-amber-500" style={{ bottom: 100 * t.median / max + "%" }} />}
        </div>)}
      </div>
      <div className="flex justify-between"><span>{stamp(d.trend[0].time)}</span><span>北京时间 · 至今</span></div>
    </div>
    <p className={muted}>高敏值按成功响应中的 L3/L4 数据统计，每个探针独立去重。{d.incomplete && "部分响应采集不完整或超过 256 个值，显示可确认的下限。"}</p>
    <div className="space-y-2 border-t border-slate-200 pt-4 dark:border-slate-800"><h4 className="font-semibold">异常记录 · 最近 20 条触发请求</h4>
      {!d.events.length && <p className={muted}>所选时段内未触发行为规则</p>}
      {d.events.map((e,i) => <div className="flex flex-wrap gap-2 text-xs" key={e.time+e.code+i}>
        <time className={muted}>{formatDateTime(e.time)}</time>
        {e.ip&&<span className="font-mono">{e.ip}</span>}
        <b className="text-rose-600 dark:text-rose-300">{BEHAVIOR_RULES.find(r => r.code === e.code)?.name}</b>{e.reason}
        {e.factId && onSelectFact && <button className={accent} onClick={() => onSelectFact(e.factId!)}>查看风险事实 →</button>}
      </div>)}
    </div>
    <div className="grid gap-6 border-t border-slate-200 pt-5 sm:grid-cols-2 dark:border-slate-800"><Ranking title="来源 IP" rows={d.ips} /><Ranking title="访问主体" rows={d.actors} /></div>
  </section>;
}

export function BehaviorTab({ onSelectFact, sample, initialEndpoint }: { initialEndpoint?: string; sample?: BehaviorSample; onSelectFact: (id: string) => void }) {
  const [reads,toggle]=useState(false);
  const [days, setDays] = useState(1);
  const [search, setSearch] = useState("");
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(10);
  const [focus,setFocus]=useState("all");
  const [usage,setUsage]=useState("business");
  const [selected, setSelected] = useState(initialEndpoint ?? "");
  const query = `days=${days}&usage=${usage}&focus=${focus}&page=${page}&pageSize=${pageSize}&q=${encodeURIComponent(search)}`;
  const state = useBehavior<{ endpoints: Endpoint[];summary?:{all:number;anomalies:number;sensitive:number} }>(query, sample?.list);
  const rows = state?.data?.endpoints;
  useEffect(() => { if (page > 1 && rows?.length === 0) setPage(1); }, [page, rows]);
  const current = rows?.find(x => x.id === selected) ?? rows?.[0];
  return (
    <section className="flex w-full flex-col gap-3.5 text-sm lg:h-full lg:min-h-0 lg:overflow-y-auto">
      <div className={panel + " flex shrink-0 flex-wrap items-center justify-between gap-3 p-3.5 shadow-sm"}>
        <Input value={search} placeholder="搜索域名或接口路径" aria-label="搜索域名或接口路径"
          leftIcon={<Search size={16} />} containerClassName="sm:w-72" maxLength={128}
          onChange={e => { setSearch(e.target.value); setPage(1); }} />
        {!sample && <Select size="sm" ariaLabel="访问类型" className="w-36" value={usage}
          options={[{value:"business",label:"业务访问"},{value:"health",label:"健康检查"}]}
          onChange={value=>{setUsage(value);setFocus("all");setSelected("");setPage(1);toggle(false);}}/>}
        {!sample && usage==="business" && <button aria-expanded={reads} className={"rounded-lg border px-3 py-2 text-xs "+accent} onClick={()=>toggle(!reads)}>{reads?"收起":"查看"}集中读取、分批读取与下载</button>}
        <Range days={days} change={n => { setDays(n); setPage(1); }} />
      </div>
      {!sample&&usage==="business"&&<div role="group" aria-label="筛选行为接口" className="flex shrink-0 flex-wrap items-center gap-2">
        {([["all","全部接口"],["anomalies","行为异常"],["sensitive","返回过高敏数据"]] as const).map(([key,label])=>
          <button key={key} type="button" aria-pressed={focus===key}
            onClick={()=>{setFocus(key);setSelected("");setPage(1);}}
            className="rounded-lg border border-slate-300 px-3 py-2 text-xs aria-pressed:border-cyan-600 aria-pressed:bg-cyan-500/10 dark:border-slate-700">
            {label} <strong className={key==="anomalies"&&state?.data?.summary?.anomalies?"text-rose-600 dark:text-rose-300":accent}>{state?.data?.summary?.[key]?.toLocaleString()??"—"}</strong>
          </button>)}
        <span className={muted}>按接口去重 · 高敏响应需结合授权判断</span>
      </div>}
      {reads && !sample && <Reads key={days} days={days} select={q=>{setSearch(q);setSelected("");setPage(1);toggle(false);}}/>}
      <p className={muted + " shrink-0 px-1 leading-5"}>{usage==="health"?"包含专用健康检查接口及共用页面上已识别的探测请求。":"业务访问不含健康检查。"}统计公网及暴露范围未知接口，包含统一 Agent 合并的访问日志，排除回放。按工作日、周末分组，优先比较近 7 天同时段，样本不足时扩至 30 天。匿名主体按 IP 统计。</p>
      {!rows?.length ? (
        <div role="status" className={panel + " border-dashed p-8 text-center " + muted}>
          {state?.error || (!rows ? "加载接口中…" : "所选时段暂无匹配的实时流量。")}
        </div>
      ) : (
        <div className="flex min-h-0 flex-1 flex-col gap-4 lg:min-h-64 lg:flex-row">
          <div className="risk-list">
            <div className={muted + " flex items-center justify-between px-1 font-medium"}>
              <span>接口列表 · {focus==="sensitive"?"高敏响应优先":"异常优先"}</span>
              <span>共 {rows[0].total.toLocaleString()} 条</span>
            </div>
            <div key={page+"-"+pageSize} aria-busy={state?.query!==query} inert={state?.query!==query} className="risk-list-scroll aria-busy:opacity-50" aria-label="接口列表" role="group">
              {rows.map(e => (
                <button key={e.id} type="button" aria-pressed={e.id === current?.id}
                  onClick={() => setSelected(e.id)} className="risk-list-item">
                  <div className="flex flex-wrap items-center gap-1.5">
                    <MethodBadge method={e.method} />
                    {e.anomalies > 0 ? (
                      <span className="rounded border border-rose-300 bg-rose-50 px-1.5 py-0.5 text-[11px] font-semibold text-rose-700 dark:border-rose-800 dark:bg-rose-950/60 dark:text-rose-300">
                        {e.anomalies.toLocaleString()} 次异常
                      </span>
                    ) : <span className={muted}>无异常</span>}
                    {!!e.sensitive&&<span className={muted}>高敏响应 {e.sensitive.toLocaleString()} 次</span>}
                    <span className={muted + " ml-auto tabular-nums"}>
                      <strong className="text-slate-800 dark:text-slate-200">{e.requests.toLocaleString()}</strong> 次请求
                    </span>
                  </div>
                  <div className="mt-2 line-clamp-2 break-all font-mono text-sm font-semibold" title={e.normalizedPath}>{e.normalizedPath}</div>
                  <div className={muted + " mt-1.5 truncate font-mono"} title={address(e)}>{address(e)}</div>
                </button>
              ))}
            </div>
            <Pagination label="行为接口分页" compact className="rounded-xl border bg-white px-3 dark:bg-slate-900"
              page={page} pageSize={pageSize} total={rows[0].total}
              onPageChange={setPage} onPageSizeChange={setPageSize} />
          </div>
          {current ? <div key={current.id} className="min-w-0 flex-1 lg:overflow-y-auto">
            <BehaviorDetail usage={usage} sample={sample} endpointId={current.id} endpoint={current} range={days} onSelectFact={onSelectFact} />
          </div> : <div className={panel+" flex flex-1 items-center justify-center border-dashed p-8 "+muted}>
            请选择一个接口查看访问趋势和来源分布
          </div>}
        </div>
      )}
    </section>
  );
}

type ReadSignal={occurredAt:string;host:string;method:string;normalizedPath:string;resourceKind:string;name:string|null;code:string;reason:string;total:number};
function Reads({days,select}:{days:number;select:(q:string)=>void}){
  const [page,change]=useState(1);
  const [rows,set,paging]=usePageData<ReadSignal[]>(page,days);
  const [error,fail]=useState("");
  useEffect(()=>{
    const c=new AbortController();
    fail("");
    apiFetch<{rows:ReadSignal[]}>("/api/v1/behavior/reads?days="+days+"&page="+page+"&pageSize=10",{signal:c.signal})
      .then(r=>{if(!c.signal.aborted)set(r.rows);})
      .catch(e=>{if(!c.signal.aborted){set(undefined);fail(e instanceof Error?e.message:"读取失败");}});
    return ()=>c.abort();
  },[days,page]);
  return <section className={panel+" shrink-0 space-y-4 p-4"}>
    <h3 className="font-semibold">全部接口与文件 · 近 {days} 天的读取线索</h3>
    <p className={muted+" leading-5"}>同一节点和接口的 5 分钟窗口内，集中读取超过 100 个不同高敏值，分批读取至少 5 批且去重达到 30 个，重复下载至少 3 次且合计达到 50 MiB。后两项要求同一凭据，默认仅观察。</p>
    {!rows?.length ? <p role="status">{error || (rows?"暂无读取线索":"加载中…")}</p> :
      <PageViewport compact page={page} pageSize={10} total={rows[0].total} loading={paging} className="max-h-64 divide-y divide-slate-200 overflow-auto dark:divide-slate-800">{rows.map((r,i)=>
        <article key={i} className="space-y-2 py-3">
          <p className={muted}>{formatDateTime(r.occurredAt)} · {r.name} · {BEHAVIOR_RULES.find(rule=>rule.code===r.code)?.name}</p>
          {r.resourceKind==="api"?<button className={accent+" break-all text-left"} onClick={()=>select(r.method+" "+r.host+r.normalizedPath)}>{r.method} {r.host}{r.normalizedPath}</button>
            :<p className="break-all">{r.method} {r.host}{r.normalizedPath}</p>}
          <p>{r.reason}</p>
        </article>)}</PageViewport>}
    {!!rows?.length && <Pagination compact page={page} pageSize={10} total={rows[0].total} onPageChange={change}/>}
  </section>;
}
