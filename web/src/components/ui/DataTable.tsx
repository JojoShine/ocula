import { PageViewport, type PageWindow } from "./Pagination";
import type { ReactNode } from "react";

export function DataTable({ label, header, children, pagination }: {
  label: string; header: ReactNode; children: ReactNode; pagination?: PageWindow;
}) {
  const frame = "min-w-0 overflow-x-auto rounded-lg border border-slate-200 dark:border-slate-800";
  const table = (
    <table aria-label={label} className="w-full min-w-[640px] text-left text-sm">
      <thead className="border-b border-slate-200 bg-slate-50 text-xs text-slate-600 dark:border-slate-800 dark:bg-slate-950/60 dark:text-slate-400 [&_th]:whitespace-nowrap [&_th]:px-3 [&_th]:py-2.5 [&_th]:font-medium">
        <tr>{header}</tr>
      </thead>
      <tbody className="divide-y divide-slate-100 text-slate-800 dark:divide-slate-800 dark:text-slate-200 [&_td]:px-3 [&_td]:py-3 [&_tr:hover]:bg-slate-50 dark:[&_tr:hover]:bg-slate-800/50">
        {children}
      </tbody>
    </table>
  );
  return pagination
    ? <PageViewport {...pagination} className={frame+(pagination.fill || pagination.total > pagination.pageSize ? "" : " max-h-[min(34.5rem,55dvh)]")+" [&_thead]:sticky [&_thead]:top-0 [&_thead]:z-10"}>{table}</PageViewport>
    : <div className={frame}>{table}</div>;
}
