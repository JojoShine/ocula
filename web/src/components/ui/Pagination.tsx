"use client";

import React, { useMemo } from "react";
import { ChevronLeft, ChevronRight } from "lucide-react";
import { Select, type SelectOption } from "@/components/ui/Select";
import {
  buildPaginationMeta,
  getVisiblePageNumbers,
} from "@/lib/pagination";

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
}

const DEFAULT_PAGE_SIZE_OPTIONS = [10, 20, 50, 100];

export function Pagination({
  page,
  pageSize,
  total,
  totalPages: totalPagesProp,
  onPageChange,
  onPageSizeChange,
  pageSizeOptions = DEFAULT_PAGE_SIZE_OPTIONS,
  compact = false,
  className = "",
}: PaginationProps) {
  const safeTotal = Number.isFinite(total) ? Math.max(0, Math.trunc(total)) : 0;

  const meta = useMemo(() => {
    const base = buildPaginationMeta(safeTotal, page, pageSize);
    if (totalPagesProp !== undefined && Number.isFinite(totalPagesProp)) {
      const overrideTotalPages = Math.max(1, Math.trunc(totalPagesProp));
      const safePage = Math.min(Math.max(1, Math.trunc(page || 1)), overrideTotalPages);
      return {
        ...base,
        page: safePage,
        totalPages: overrideTotalPages,
        hasNext: safePage < overrideTotalPages,
        hasPrev: safePage > 1,
      };
    }
    return base;
  }, [safeTotal, page, pageSize, totalPagesProp]);

  const selectOptions = useMemo<SelectOption<string>[]>(() => {
    const merged = new Set<number>(
      pageSizeOptions.filter((n) => Number.isFinite(n) && n > 0).map((n) => Math.trunc(n))
    );
    if (Number.isFinite(meta.pageSize) && meta.pageSize > 0) {
      merged.add(meta.pageSize);
    }
    return Array.from(merged)
      .sort((a, b) => a - b)
      .map((size) => ({
        value: String(size),
        label: compact ? `${size}/页` : `${size} 条/页`,
      }));
  }, [pageSizeOptions, meta.pageSize, compact]);

  const visiblePages = useMemo(
    () => getVisiblePageNumbers(meta.page, meta.totalPages, compact ? 0 : 1),
    [meta.page, meta.totalPages, compact]
  );

  if (safeTotal === 0) {
    return null;
  }

  const handlePageChange = (targetPage: number) => {
    const clamped = Math.min(Math.max(1, targetPage), meta.totalPages);
    if (clamped !== meta.page) {
      onPageChange(clamped);
    }
  };

  const handlePageSizeChange = (nextValue: string) => {
    const nextSize = Number(nextValue);
    if (!Number.isFinite(nextSize) || nextSize <= 0 || nextSize === meta.pageSize) {
      return;
    }
    onPageSizeChange?.(nextSize);
    if (meta.page !== 1) {
      onPageChange(1);
    }
  };

  const buttonBase = compact
    ? "inline-flex h-7 min-w-7 items-center justify-center rounded-md border px-1.5 text-xs font-medium transition-colors focus:outline-none focus-visible:border-cyan-500 focus-visible:ring-2 focus-visible:ring-cyan-500/20"
    : "inline-flex h-8 min-w-8 items-center justify-center rounded-lg border px-2 text-xs font-medium transition-colors focus:outline-none focus-visible:border-cyan-500 focus-visible:ring-2 focus-visible:ring-cyan-500/20";

  const inactiveButtonClass =
    "border-slate-200 bg-white text-slate-700 hover:border-slate-300 hover:bg-slate-50 hover:text-slate-900 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200 dark:hover:border-slate-600 dark:hover:bg-slate-800 dark:hover:text-white";

  const activeButtonClass =
    "bg-cyan-600 text-white border-cyan-600 hover:bg-cyan-500 dark:bg-cyan-600 dark:text-white dark:border-cyan-600 dark:hover:bg-cyan-500";

  const disabledButtonClass =
    "disabled:cursor-not-allowed disabled:opacity-45 disabled:hover:border-slate-200 disabled:hover:bg-white disabled:hover:text-slate-700 dark:disabled:hover:border-slate-700 dark:disabled:hover:bg-slate-900 dark:disabled:hover:text-slate-200";

  return (
    <nav
      aria-label="分页导航"
      className={`flex flex-wrap items-center justify-between gap-2 ${
        compact ? "text-xs" : "gap-3 text-xs sm:text-sm"
      } ${className}`}
    >
      <div className="flex flex-wrap items-center gap-2 text-slate-600 dark:text-slate-400">
        <span className="whitespace-nowrap">
          共{" "}
          <span className="font-semibold text-slate-900 dark:text-slate-100">
            {meta.total}
          </span>{" "}
          条
        </span>
        {!compact && (
          <span className="whitespace-nowrap text-slate-500 dark:text-slate-400">
            第{" "}
            <span className="font-medium text-slate-800 dark:text-slate-200">
              {meta.page}/{meta.totalPages}
            </span>{" "}
            页
          </span>
        )}
        {onPageSizeChange && (
          <Select
            value={String(meta.pageSize)}
            onChange={handlePageSizeChange}
            options={selectOptions}
            size="sm"
            ariaLabel="每页条数"
            className={compact ? "w-[86px]" : "w-[108px]"}
          />
        )}
      </div>

      {meta.totalPages > 1 && (
        <div className="flex items-center gap-1">
          <button
            type="button"
            aria-label="上一页"
            disabled={!meta.hasPrev}
            onClick={() => handlePageChange(meta.page - 1)}
            className={`${buttonBase} ${inactiveButtonClass} ${disabledButtonClass}`}
          >
            <ChevronLeft className="h-3.5 w-3.5" />
          </button>

          {visiblePages.map((token, idx) => {
            if (token === "ellipsis") {
              return (
                <span
                  key={`ellipsis-${idx}`}
                  aria-hidden="true"
                  className={`inline-flex items-center justify-center select-none text-slate-400 dark:text-slate-500 ${
                    compact ? "h-7 min-w-5 px-0.5 text-xs" : "h-8 min-w-6 px-1 text-xs"
                  }`}
                >
                  …
                </span>
              );
            }

            const isCurrent = token === meta.page;
            return (
              <button
                key={token}
                type="button"
                aria-label={`第 ${token} 页`}
                aria-current={isCurrent ? "page" : undefined}
                onClick={() => handlePageChange(token)}
                className={`${buttonBase} ${
                  isCurrent ? activeButtonClass : inactiveButtonClass
                }`}
              >
                {token}
              </button>
            );
          })}

          <button
            type="button"
            aria-label="下一页"
            disabled={!meta.hasNext}
            onClick={() => handlePageChange(meta.page + 1)}
            className={`${buttonBase} ${inactiveButtonClass} ${disabledButtonClass}`}
          >
            <ChevronRight className="h-3.5 w-3.5" />
          </button>
        </div>
      )}
    </nav>
  );
}

export default Pagination;
