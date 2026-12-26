"use client";

import { useCallback, useLayoutEffect, useRef, useState, type ReactNode } from "react";
import { Select } from "./Select";
import { ChevronLeft, ChevronRight } from "lucide-react";
import { buildPaginationMeta, getVisiblePageNumbers } from "@/lib/pagination";

export interface PaginationProps {
  page: number;
  pageSize: number;
  total: number;
  totalPages?: number;
  onPageChange: (page: number) => void;
  onPageSizeChange?: (pageSize: number) => void;
  pageSizeOptions?: number[];
  compact?: boolean;
  className?: string;
  label?: string;
}

// Retain pagination metadata while changing pages, never across filters or assets.
export function usePageData<T>(page: number, ...filters: unknown[]) {
  const scope = JSON.stringify(filters);
  const [result, store] = useState<{scope: string; page: number; data: T}>();
  const set = useCallback((data: T | undefined) => {
    store(data === undefined ? undefined : {scope, page, data});
  }, [scope, page]);
  const current = result?.scope === scope ? result : undefined;
  return [current?.data, set, !!current && current.page !== page] as const;
}

export type PageWindow = Pick<PaginationProps, "page" | "pageSize" | "total" | "compact"> & { fill?: boolean };

export function usePageHeight(enabled: boolean) {
  const viewport = useRef<HTMLDivElement>(null);
  useLayoutEffect(() => {
    const list = viewport.current;
    const main = list?.closest("main");
    const pager = list?.nextElementSibling;
    if (!enabled || !list || !main || !pager?.matches(".ocula-pages") || list.closest("dialog, [role=dialog]")) return;

    const parents: HTMLElement[] = [];
    for (let el = list.parentElement; el; el = el.parentElement) {
      parents.push(el);
      if (el === main) break;
    }
    const fit = () => {
      // Measure at the top of the page, even after scrolling a nested panel.
      let bottom = main.getBoundingClientRect().bottom;
      for (const el of parents) {
        const style = getComputedStyle(el);
        bottom -= el.scrollTop + parseFloat(style.paddingBottom) + parseFloat(style.borderBottomWidth);
      }
      const available = Math.floor(list.getBoundingClientRect().height + bottom - pager.getBoundingClientRect().bottom);
      const height = available > 0 ? Math.max(240, available) + "px" : "";
      if (list.style.height !== height) list.style.height = height;
    };
    fit();
    let frame = 0;
    const observer = new ResizeObserver(() => {
      cancelAnimationFrame(frame);
      frame = requestAnimationFrame(fit);
    });
    parents.forEach(el => observer.observe(el));
    observer.observe(pager);
    return () => {
      observer.disconnect();
      cancelAnimationFrame(frame);
      list.style.height = "";
    };
  }, [enabled]);
  return viewport;
}

export function PageViewport({ page, pageSize, total, compact, fill, children, className = "", loading }: PageWindow & {
  children: ReactNode; className?: string; loading?: boolean;
}) {
  const viewport = usePageHeight(total > pageSize && !compact && !fill);
  useLayoutEffect(() => {
    if (viewport.current) viewport.current.scrollTop = 0;
  }, [page, pageSize]);
  const height = compact ? "h-[min(20rem,42dvh)]" : "h-[min(34.5rem,55dvh)]";
  return (
    <div ref={viewport} aria-busy={loading}
      className={className + (fill ? " min-h-40 flex-1 overflow-y-auto [scrollbar-gutter:stable]" : total > pageSize ? " overflow-y-auto [scrollbar-gutter:stable] " + height : "")}>
      {loading ? <p role="status" className="p-4 text-sm text-slate-500">正在加载…</p> : children}
    </div>
  );
}

const control = "inline-flex h-8 min-w-8 items-center justify-center rounded-lg border px-2 text-xs font-medium transition-colors focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-1 focus-visible:outline-cyan-500";
const idle = "border-slate-200 bg-white text-slate-700 enabled:hover:border-cyan-500 disabled:cursor-not-allowed disabled:opacity-40 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200";
const selected = "border-cyan-700 bg-cyan-700 text-white dark:border-cyan-500 dark:bg-cyan-950 dark:text-cyan-200";

export function Pagination({
  page, pageSize, total, totalPages, onPageChange, onPageSizeChange,
  pageSizeOptions = [10, 20, 50], compact = false, className = "", label = "分页导航",
}: PaginationProps) {
  const meta = buildPaginationMeta(total, page, pageSize);
  if (!meta.total) return null;

  const pages = totalPages && Number.isFinite(totalPages) ? Math.max(1, Math.trunc(totalPages)) : meta.totalPages;
  const current = Math.min(Math.max(1, Math.trunc(page) || 1), pages);
  const sizes = [...new Set([...pageSizeOptions, meta.pageSize])].filter(n => Number.isInteger(n) && n > 0).sort((a,b) => a-b);
  const tokens = getVisiblePageNumbers(current, pages, compact ? 0 : 1);
  const digits = String(pages).length;
  const slot = { width: Math.max(2, digits * 0.5 + 1.25) + "rem" };
  const go = (next: number) => {
    if (next !== current && next >= 1 && next <= pages) onPageChange(next);
  };

  return (
    <nav aria-label={label} className={"ocula-pages flex shrink-0 flex-wrap items-center justify-between gap-2 border-t border-slate-200 py-3 text-xs tabular-nums text-slate-600 dark:border-slate-800 dark:text-slate-400 "+className}>
      <div className="flex flex-wrap items-center gap-3">
        <span aria-live="polite" className="whitespace-nowrap">共 <b className="font-semibold text-slate-900 dark:text-slate-100">{meta.total.toLocaleString("zh-CN")}</b> 条</span>
        {onPageSizeChange && (
          <Select size="sm" className="w-24" ariaLabel="每页条数" value={String(meta.pageSize)}
            options={sizes.map(size=>({value:String(size),label:size+" 条/页"}))}
            onChange={value=>{onPageSizeChange(Number(value));go(1);}}/>
        )}
      </div>
      {pages > 1 && <div className="flex max-w-full flex-wrap items-center gap-1">
        <button type="button" aria-label="上一页" className={control+" "+idle} disabled={current===1} onClick={()=>go(current-1)}><ChevronLeft size={15}/></button>
        <span className="ocula-page-position px-1 text-center" style={{ minWidth: (digits * 2 + 4) + "ch" }} aria-current="page">{current} / {pages}</span>
        <span className="ocula-page-numbers flex flex-wrap items-center gap-1">
          {tokens.map((n,i)=>n==="ellipsis" ?
            <span aria-hidden="true" key={"gap"+i} style={slot} className="text-center">…</span> :
            <button key={n} style={slot} type="button" aria-label={`第 ${n} 页`} aria-current={n===current ? "page" : undefined}
              onClick={()=>go(n)} className={control+" "+(n===current ? selected : idle)}>{n}</button>)}
        </span>
        <button type="button" aria-label="下一页" className={control+" "+idle} disabled={current===pages} onClick={()=>go(current+1)}><ChevronRight size={15}/></button>
      </div>}
    </nav>
  );
}

export default Pagination;
