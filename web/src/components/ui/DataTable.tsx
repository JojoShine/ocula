import type { ReactNode } from "react";

export function DataTable({ label, header, children }: { label: string; header: ReactNode; children: ReactNode }) {
  return (
    <div className="min-w-0 overflow-x-auto rounded-lg border border-slate-200 dark:border-slate-800">
      <table aria-label={label} className="w-full min-w-[640px] text-left text-sm">
        <thead className="border-b border-slate-200 bg-slate-50 text-xs text-slate-600 dark:border-slate-800 dark:bg-slate-950/60 dark:text-slate-400 [&_th]:whitespace-nowrap [&_th]:px-3 [&_th]:py-2.5 [&_th]:font-medium">
          <tr>{header}</tr>
        </thead>
        <tbody className="divide-y divide-slate-100 text-slate-800 dark:divide-slate-800 dark:text-slate-200 [&_td]:px-3 [&_td]:py-3 [&_tr:hover]:bg-slate-50 dark:[&_tr:hover]:bg-slate-800/50">
          {children}
        </tbody>
      </table>
    </div>
  );
}
