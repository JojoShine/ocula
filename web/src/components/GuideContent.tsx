"use client";

import { useEffect, useState } from "react";
import Markdown from "markdown-to-jsx";
import { apiFetch, formatDateTime } from "@/lib/ui-types";
import { sourceStatus, type IntelState } from "@/lib/intel-status";

type Chapter = { label: string; content: string };

function UpdateSummary() {
  const [data, setData] = useState<IntelState | null>();
  useEffect(() => {
    const controller = new AbortController();
    apiFetch<IntelState>("/api/v1/engines/intel", { signal: controller.signal, cache: "no-store" })
      .then(setData)
      .catch(() => { if (!controller.signal.aborted) setData(null); });
    return () => controller.abort();
  }, []);

  if (!data) return <p role="status" className="mt-4 text-sm">
    {data === null ? "暂时无法读取更新状态，请到「系统设置 → 检测引擎 → 规则与情报更新」核对。" : "正在读取本环境的更新状态…"}
  </p>;
  const { cve, sources, configured } = data;
  const result = cve?.lastSyncStatus === "ok" ? "成功" : cve?.lastSyncStatus === "partial" ? "部分成功"
    : cve?.lastSyncStatus === "failed" ? "失败" : "暂无同步结果";
  return <section aria-label="本环境更新情况" className="mt-6 space-y-4 border-t border-slate-200 pt-6 leading-6 dark:border-slate-800">
    <h3 className="text-base font-semibold text-slate-900 dark:text-slate-100">本环境更新情况</h3>
    <div className="grid gap-3 md:grid-cols-3">
      {sources.filter(s => s.feed).map(s =>
        <div key={s.id} className="space-y-1 rounded-lg bg-slate-50 px-4 py-3 dark:bg-slate-800/60">
          <div className="flex flex-wrap items-center justify-between gap-x-2">
            <strong>{s.name}</strong>
            <span className={s.error || s.stale ? "text-amber-700 dark:text-amber-400" : "text-xs"}>{sourceStatus(s, configured)}</span>
          </div>
          <p>{s.count.toLocaleString("zh-CN")} 项指标</p>
          <p className="text-xs leading-5 text-slate-500 dark:text-slate-400">上次成功 <span className="whitespace-nowrap">{formatDateTime(s.success)}</span></p>
        </div>)}
    </div>
    <p>漏洞库 · {cve?.autoSync === false ? "自动同步已暂停" : `每 ${cve?.syncIntervalHours ?? 24} 小时`} · {result} <span className="whitespace-nowrap">{formatDateTime(cve?.lastSyncAt)}</span></p>
    <details className="border-y border-slate-200 dark:border-slate-800">
      <summary className="cursor-pointer py-3 text-cyan-700 dark:text-cyan-300">查看第三方规则版本检查结果</summary>
      <ul className="divide-y divide-slate-200 pb-2 dark:divide-slate-800">
        {sources.filter(s => !s.feed).map(s =>
          <li key={s.id} className="grid grid-cols-[1fr_auto] items-center gap-x-4 gap-y-1 py-2 sm:grid-cols-[10rem_8rem_1fr]">
            <span className="font-medium">{s.name}</span>
            <span>{sourceStatus(s, configured)}</span>
            {s.success && <span className="col-span-full text-xs tabular-nums text-slate-500 sm:col-auto dark:text-slate-400">上次成功 {formatDateTime(s.success)}</span>}
          </li>)}
      </ul>
    </details>
    <p className="text-xs leading-5 text-slate-500 dark:text-slate-400">指标数是库中可比对的条目数。查看版本或重试同步，请到「系统设置 → 检测引擎 → 规则与情报更新」。</p>
  </section>;
}

export default function GuideContent() {
  const [chapters, setChapters] = useState<Chapter[]>([]);
  const [index, setIndex] = useState(0);
  const [error, setError] = useState(false);
  const [attempt, setAttempt] = useState(0);

  useEffect(() => {
    const controller = new AbortController();
    apiFetch<Chapter[]>("/guide", { signal: controller.signal })
      .then(data => {
        if (!Array.isArray(data) || !data.length) throw new Error("指南内容为空");
        setChapters(data);
      })
      .catch(() => { if (!controller.signal.aborted) setError(true); });
    return () => controller.abort();
  }, [attempt]);

  if (error) return <div role="alert" className="m-auto text-sm">操作指南加载失败
    <button type="button" className="ml-2 text-cyan-600" onClick={() => { setError(false); setAttempt(n => n + 1); }}>重新加载</button>
  </div>;
  const chapter = chapters[index];
  if (!chapter) return <p role="status" className="m-auto text-sm">正在加载操作指南…</p>;

  return <>
    <nav aria-label="指南目录" className="grid shrink-0 grid-cols-4 border-b border-slate-200 px-1 sm:flex sm:gap-4 sm:px-8 dark:border-slate-800">
      {chapters.map((c, i) =>
        <button type="button" key={c.label} aria-current={i === index ? "page" : undefined} onClick={() => setIndex(i)}
          className="border-b-2 border-transparent px-1 py-3 text-sm text-slate-600 hover:text-cyan-700 aria-[current=page]:border-cyan-600 aria-[current=page]:font-semibold aria-[current=page]:text-cyan-800 sm:px-2 dark:text-slate-400 dark:aria-[current=page]:text-cyan-300">
          {c.label}
        </button>)}
    </nav>
    <article key={chapter.label} aria-label={chapter.label} tabIndex={0}
      className="min-h-0 flex-1 overflow-y-auto overscroll-contain p-4 text-sm leading-6 text-slate-700 focus-visible:outline-cyan-500 sm:px-10 sm:py-6 dark:text-slate-300">
      <Markdown className="guide-prose" options={{ disableParsingRawHTML: true, disableAutoLink: true }}>
        {chapter.content}
      </Markdown>
      {index === 0 && <UpdateSummary />}
    </article>
  </>;
}
