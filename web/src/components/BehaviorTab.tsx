"use client";

import { useEffect, useState } from "react";
import { MapPin } from "lucide-react";
import { Input } from "@/components/ui/Input";
import { Pagination } from "@/components/ui/Pagination";
import { apiFetch, formatDateTime } from "@/lib/ui-types";
import { BEHAVIOR_RULES } from "@/lib/behavior-rules";

type Endpoint = { id: string; host: string; method: string; normalizedPath: string; observedPort: number; requests: number; anomalies: number; total: number };
type Rank = { name: string; count: number; location?: string };
type Detail = {
  requests: number; actorCount: number; bytes: number; sensitive: number; distinct: number; incomplete: boolean;
  mature: boolean; current: number; ref: { median: number; days: number; samples: number } | null;
  trend: { time: number; requests: number; median: number | null; abnormal: boolean }[];
  events: { time: string; reason: string; code: string; factId?: string }[];
  ips: Rank[]; actors: Rank[];
};

const panel = "rounded-xl border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900";
const muted = "text-xs text-slate-500 dark:text-slate-400";
const accent = "text-cyan-700 dark:text-cyan-300";

function useBehavior<T>(query: string) {
  const [state, set] = useState<{ query: string; data?: T; error?: string }>();
  useEffect(() => {
    const controller = new AbortController();
    apiFetch<T>("/api/v1/behavior?" + query, { signal: controller.signal })
      .then(data => set({ query, data }))
      .catch(() => { if (!controller.signal.aborted) set({ query, error: "读取行为统计失败" }); });
    return () => controller.abort();
  }, [query]);
  return state?.query === query ? state : undefined;
}

function Range({ days, change }: { days: number; change: (n: number) => void }) {
  return <div className="flex gap-1 text-xs">{[1, 7, 30].map(n =>
    <button key={n} aria-pressed={days === n} onClick={() => change(n)}
      className={`rounded-md px-3 py-1.5 ${days === n ? "bg-cyan-700 text-white" : "hover:bg-slate-100 dark:hover:bg-slate-800"}`}>
      {n === 1 ? "24 小时" : n + " 天"}
    </button>)}</div>;
}

function Ranking({ title, rows }: { title: string; rows: Rank[] }) {
  return <div className="min-w-0 space-y-2"><h4 className="font-semibold">{title} · 前 10</h4>
    {!rows.length && <p className={muted}>暂无记录</p>}
    {rows.map(row => <div key={row.name} className="relative flex justify-between gap-2 py-1 font-mono text-xs">
      <div className="min-w-0">
        <div className={row.location ? "break-all" : "truncate"} title={row.name}>{row.name}</div>
        {row.location && <div className={muted + " mt-1 flex items-start gap-1 font-sans"} title="IP 归属地仅供参考">
          <MapPin aria-hidden="true" className="mt-0.5 size-3 shrink-0" />{row.location}
        </div>}
      </div>
      <strong>{row.count}</strong>
      <div className="absolute bottom-0 h-0.5 bg-cyan-500/50" style={{ width: 100 * row.count / rows[0].count + "%" }} />
    </div>)}
  </div>;
}

export function BehaviorDetail({ endpointId, range, onSelectFact }: { endpointId: string; range?: number; onSelectFact?: (id: string) => void }) {
  const [local, setLocal] = useState(1);
  const days = range ?? local;
  const state = useBehavior<Detail>(`endpointId=${encodeURIComponent(endpointId)}&days=${days}`);
  const d = state?.data;
  if (!d) return <p className={muted}>{state?.error || "读取访问统计中…"}</p>;
  const max = Math.max(1, ...d.trend.flatMap(t => [t.requests, t.median || 0]));
  const stamp = (ms: number) => new Date(ms).toLocaleString("zh-CN", { timeZone: "Asia/Shanghai", month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit" });
  return <section className={panel + " min-w-0 space-y-4 p-4 text-sm"}>
    <div className="flex flex-wrap items-center justify-between gap-2">
      <h3 className="font-semibold">访问趋势</h3>{!range && <Range days={days} change={setLocal} />}
      <span className={muted}>{!d.mature ? "观察期 · 未满 7 天" : !d.ref ? "同期样本不足 3 天" : "已建立同期基线"}</span>
    </div>
    <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 xl:grid-cols-5">
      {[["请求次数", d.requests], ["访问主体", d.actorCount], ["响应字节", d.bytes], ["高敏命中", d.sensitive], ["去重高敏值", (d.incomplete ? "≥ " : "") + d.distinct.toLocaleString()]].map(([key, n]) =>
        <div key={key}><div className={muted}>{key}</div><strong className="break-words text-lg tabular-nums">{n.toLocaleString()}</strong></div>)}
    </div>
    <p className={accent}>最近 5 分钟 {d.current} 次{d.ref && ` · 近 ${d.ref.days} 天同期中位数 ${d.ref.median} 次（${d.ref.samples} 天） · ${(d.current / d.ref.median).toFixed(1)} 倍`}</p>
    <div className={muted}>
      <div className="flex flex-wrap justify-between gap-2"><span>每 {days === 1 ? "小时" : days === 7 ? "6 小时" : "天"}请求数 · 上限 {max}</span>
        <span><b className={accent}>■ 实际</b>　<b className="text-amber-600 dark:text-amber-300">━ 同期中位数</b>　<b className="text-rose-500">■ 异常</b></span>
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
    <div className="space-y-2"><h4 className="font-semibold">异常记录</h4>
      {!d.events.length && <p className={muted}>所选时段内未触发行为规则</p>}
      {d.events.map(e => <div className="flex flex-wrap gap-2 text-xs" key={e.time+e.code}>
        <time className={muted}>{formatDateTime(e.time)}</time>
        <b className="text-rose-600 dark:text-rose-300">{BEHAVIOR_RULES.find(r => r.code === e.code)?.name}</b>{e.reason}
        {e.factId && onSelectFact && <button className={accent} onClick={() => onSelectFact(e.factId!)}>查看风险事实 →</button>}
      </div>)}
    </div>
    <div className="grid gap-5 sm:grid-cols-2"><Ranking title="来源 IP" rows={d.ips} /><Ranking title="访问主体" rows={d.actors} /></div>
  </section>;
}

export function BehaviorTab({ onSelectFact }: { onSelectFact: (id: string) => void }) {
  const [days, setDays] = useState(1);
  const [search, setSearch] = useState("");
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(10);
  const [selected, setSelected] = useState("");
  const state = useBehavior<{ endpoints: Endpoint[] }>(`days=${days}&page=${page}&pageSize=${pageSize}&q=${encodeURIComponent(search)}`);
  const rows = state?.data?.endpoints;
  useEffect(() => { if (page > 1 && rows?.length === 0) setPage(1); }, [page, rows]);
  const current = rows?.find(x => x.id === selected) || rows?.[0];
  return <section className="min-w-0 space-y-4 text-sm">
    <div className="flex flex-wrap items-center justify-between gap-3">
      <Input value={search} placeholder="搜索域名或接口路径" aria-label="搜索域名或接口路径" className="sm:w-72"
        onChange={e => { setSearch(e.target.value); setPage(1); }} />
      <Range days={days} change={n => { setDays(n); setPage(1); }} />
    </div>
    <p className={muted}>统计实时探针采集的公网及暴露范围未知接口，排除日志和回放。按工作日、周末分组，优先比较近 7 天同时段，样本不足时扩至 30 天。匿名主体按 IP 统计。</p>
    {!rows ? <p>{state?.error || "加载接口中…"}</p> : !current ? <p>所选时段暂无匹配的实时流量。</p> :
      <div className="grid items-start gap-4 lg:grid-cols-[minmax(260px,32%)_minmax(0,1fr)]">
        <div className={panel + " min-w-0 divide-y divide-slate-200 dark:divide-slate-800"}>
          {rows.map(e => <button key={e.id} aria-pressed={e.id === current.id} onClick={() => setSelected(e.id)}
            className={`block w-full space-y-1 p-3 text-left ${e.id === current.id ? "bg-cyan-500/10 ring-1 ring-inset ring-cyan-500" : "hover:bg-slate-400/10"}`}>
            <div className="break-all font-mono text-xs font-semibold">{e.method} {e.normalizedPath}</div>
            <div className={muted + " break-all"}>{e.host}{e.observedPort ? ":" + e.observedPort : ""}</div>
            <div className="flex justify-between text-xs">{e.requests.toLocaleString()} 次请求{!!e.anomalies && <span className="text-rose-500">{e.anomalies} 次异常</span>}</div>
          </button>)}
          <Pagination label="行为接口分页" compact className="px-3" page={page} pageSize={pageSize} total={current.total}
            onPageChange={setPage} onPageSizeChange={setPageSize} />
        </div>
        <BehaviorDetail endpointId={current.id} range={days} onSelectFact={onSelectFact} />
      </div>}
  </section>;
}
