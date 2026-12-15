"use client";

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
        <span className="ocula-page-position px-1" aria-current="page">{current} / {pages}</span>
        <span className="ocula-page-numbers flex flex-wrap items-center gap-1">
          {tokens.map((n,i)=>n==="ellipsis" ?
            <span aria-hidden="true" key={"gap"+i} className="px-1">…</span> :
            <button key={n} type="button" aria-label={`第 ${n} 页`} aria-current={n===current ? "page" : undefined}
              onClick={()=>go(n)} className={control+" "+(n===current ? selected : idle)}>{n}</button>)}
        </span>
        <button type="button" aria-label="下一页" className={control+" "+idle} disabled={current===pages} onClick={()=>go(current+1)}><ChevronRight size={15}/></button>
      </div>}
    </nav>
  );
}

export default Pagination;
