const METHOD_BADGE_CLASS: Record<string, string> = {
  GET: "bg-sky-100 text-sky-800 border-sky-300 dark:bg-sky-950/70 dark:text-sky-300 dark:border-sky-800",
  POST: "bg-emerald-100 text-emerald-800 border-emerald-300 dark:bg-emerald-950/70 dark:text-emerald-300 dark:border-emerald-800",
  PUT: "bg-amber-100 text-amber-800 border-amber-300 dark:bg-amber-950/70 dark:text-amber-300 dark:border-amber-800",
  PATCH: "bg-violet-100 text-violet-800 border-violet-300 dark:bg-violet-950/70 dark:text-violet-300 dark:border-violet-800",
  DELETE: "bg-rose-100 text-rose-800 border-rose-300 dark:bg-rose-950/70 dark:text-rose-300 dark:border-rose-800",
};

export function MethodBadge({ method }: { method: string }) {
  return (
    <span
      className={`rounded border px-1.5 py-0.5 font-mono text-[11px] font-bold ${
        METHOD_BADGE_CLASS[method.toUpperCase()] ??
        "bg-slate-100 text-slate-700 border-slate-300 dark:bg-slate-800 dark:text-slate-200 dark:border-slate-700"
      }`}
    >
      {method}
    </span>
  );
}
