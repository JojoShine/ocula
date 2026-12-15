"use client";

import { useEffect, useState } from "react";
import { Input } from "@/components/ui/Input";
import { Pagination } from "@/components/ui/Pagination";
import { apiFetch } from "@/lib/ui-types";

interface AttackGroup {
  assetId: string;
  host: string;
  ruleCode: string;
  observedPort: number;
  sourceKey: string;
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
  outcome: string;
  reason: string;
  coverage: string;
  blocked: boolean;
  sourceKind: string;
  decisionVersion: number;
}

type Page<T> = { items: T[]; total?: number };

const outcomeLabels: Record<string, string> = { attempt: "未见成功证据", blocked: "已拦截", impact: "已证实影响" };
const reasonLabels: Record<string, string> = {
  no_impact_evidence: "请求命中路径穿越特征",
  legacy_evidence_insufficient: "历史证据不足",
  file_disclosed: "响应内容与请求目标文件相符",
  gateway_denied: "网关记录了同一请求的拒绝动作",
  unauthorized_read: "后端审计确认越权读取",
};
const coverageLabels: Record<string, string> = {
  full: "已检查响应正文", missing: "无可检查的响应正文", truncated: "响应正文截断",
  unknown: "正文覆盖未知", historical_snippet: "历史脱敏响应摘要",
};
const sourceLabels: Record<string, string> = { agent: "采集 Agent", har: "HAR 导入", history: "历史记录" };

function useAttackPage<T>(query: string) {
  const [result, setResult] = useState<{ query: string; page?: Page<T>; error?: string } | null>(null);
  useEffect(() => {
    const abort = new AbortController();
    void apiFetch<Page<T>>(`/api/v1/attack-events?${query}`, { signal: abort.signal })
      .then((page) => { if (!abort.signal.aborted) setResult({ query, page }); })
      .catch((error: Error) => { if (!abort.signal.aborted) setResult({ query, error: error.message }); });
    return () => abort.abort();
  }, [query]);
  return result?.query === query ? result : null;
}

function EventDetails({ group }: { group: AttackGroup }) {
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(20);
  const result = useAttackPage<AttackEvent>(new URLSearchParams({
    assetId: group.assetId, ruleCode: group.ruleCode, bucket: group.bucket, sourceKey: group.sourceKey,
    observedPort: String(group.observedPort), page: String(page), pageSize: String(pageSize),
  }).toString());
  if (!result) return <p role="status" className="p-3">正在加载证据…</p>;
  if (result.error) return <p role="alert" className="p-3 text-red-600 dark:text-red-300">{result.error}</p>;
  return (
    <div className="space-y-3 border-t border-slate-200 p-3 dark:border-slate-700">
      <ul className="divide-y divide-slate-200 dark:divide-slate-700">
        {result.page?.items.map((event) => (
          <li className="space-y-1 py-2 text-sm" key={event.id}>
            <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
              <time dateTime={event.occurredAt}>{new Date(event.occurredAt).toLocaleString()}</time>
              <code>HTTP {event.httpStatus}</code>
              <strong>{outcomeLabels[event.outcome]}</strong>
              {event.blocked && event.outcome !== "blocked" && <span>另有拦截证据</span>}
            </div>
            <code className="block break-all">{event.method} {event.normalizedPath}</code>
            <p className="text-slate-600 dark:text-slate-400">
              {reasonLabels[event.reason]} · {coverageLabels[event.coverage]} · {sourceLabels[event.sourceKind]} · 判定版本 {event.decisionVersion}
            </p>
          </li>
        ))}
      </ul>
      <Pagination label="事件明细分页" compact page={page} pageSize={pageSize} total={group.requests}
        onPageChange={setPage} onPageSizeChange={setPageSize}/>
    </div>
  );
}

export function AttackEventsTab() {
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(20);
  const [day, setDay] = useState("");
  const [opened, setOpened] = useState<string | null>(null);
  const query = new URLSearchParams({ page: String(page), pageSize: String(pageSize) });
  if (day) {
    const start = new Date(`${day}T00:00:00`);
    if (Number.isFinite(start.getTime())) {
      const end = new Date(start);
      end.setDate(end.getDate() + 1);
      query.set("from", start.toISOString());
      query.set("to", end.toISOString());
    }
  }
  const result = useAttackPage<AttackGroup>(query.toString());
  useEffect(() => { if (page > 1 && result?.page?.items.length === 0) setPage(1); }, [page, result]);
  return (
    <section aria-label="攻击事件" className="min-w-0 space-y-4">
      <label className="flex flex-wrap items-center gap-3 text-sm">
        日期
        <Input type="date" value={day} onChange={(event) => { setDay(event.target.value); setPage(1); setOpened(null); }}
          className="max-w-44 dark:[color-scheme:dark]" />
        {!day && <span className="text-slate-500 dark:text-slate-400">最近 7 天</span>}
      </label>
      {!result && <p role="status">正在加载攻击事件…</p>}
      {result?.error && <p role="alert" className="text-red-600 dark:text-red-300">{result.error}</p>}
      {result?.page?.items.length === 0 && <p>此时间范围暂无攻击事件。</p>}
      {result?.page?.items.map((group) => {
        const key = `${group.assetId}:${group.observedPort}:${group.bucket}:${group.ruleCode}:${group.sourceKey}`;
        const expanded = opened === key;
        return (
          <article key={key} className="overflow-hidden rounded-xl border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900">
            <button type="button" aria-expanded={expanded} onClick={() => setOpened(expanded ? null : key)}
              className="block w-full p-3 text-left hover:bg-slate-50 dark:hover:bg-slate-800">
              <div className="flex flex-wrap justify-between gap-2">
                <strong>路径穿越与文件读取</strong>
                <time dateTime={group.bucket}>{new Date(group.bucket).toLocaleString()} 起 · 5 分钟</time>
              </div>
              <div className="mt-1 flex flex-wrap gap-x-3 text-sm text-slate-600 dark:text-slate-300">
                <code className="break-all">{group.host}{group.observedPort ? `:${group.observedPort}` : ""}</code>
                <span>{group.sourceKey ? `来源 ${group.sourceKey.slice(0, 8)}` : "来源不明"}</span>
                <span>请求 {group.requests} 次</span><span>路径 {group.paths} 条</span>
                <span>未见成功 {group.attempts} · 已拦截 {group.blocked} · 已证实影响 {group.impacts}</span>
              </div>
            </button>
            {expanded && <EventDetails group={group} />}
          </article>
        );
      })}
      <Pagination label="攻击事件分页" page={page} pageSize={pageSize} total={result?.page?.total ?? 0}
        onPageChange={next=>{setPage(next);setOpened(null);}} onPageSizeChange={size=>{setPageSize(size);setOpened(null);}}/>
    </section>
  );
}
