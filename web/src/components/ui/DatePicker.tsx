"use client";

import { useEffect, useId, useRef, useState } from "react";
import { CalendarDays, ChevronDown, ChevronLeft, ChevronRight } from "lucide-react";
import { BASE_FIELD_CLASSES } from "./Input";

function localDay(date: Date) {
  return [date.getFullYear(), date.getMonth() + 1, date.getDate()].map(n => String(n).padStart(2, "0")).join("-");
}

const daySteps: Record<string, number> = { ArrowLeft: -1, ArrowRight: 1, ArrowUp: -7, ArrowDown: 7 };
const control = "rounded-md px-2 py-1.5 text-xs font-medium hover:bg-slate-100 focus-visible:outline-cyan-500 disabled:opacity-30 dark:hover:bg-slate-800";

export function DatePicker({ value, onChange, label, resetLabel, placeholder = resetLabel }: {
  value: string;
  onChange: (day: string) => void;
  label: string;
  resetLabel: string;
  placeholder?: string;
}) {
  const [cursor, setCursor] = useState<Date | null>(null);
  const root = useRef<HTMLDivElement>(null);
  const trigger = useRef<HTMLButtonElement>(null);
  const id = useId();
  const open = cursor !== null;
  const now = new Date();
  const today = localDay(now);
  const year = (cursor ?? now).getFullYear();
  const month = (cursor ?? now).getMonth();
  const first = new Date(year, month, 1);
  const offset = (first.getDay() + 6) % 7;
  const days = new Date(year, month + 1, 0).getDate();

  useEffect(() => {
    if (!open) return;
    const outside = (e: Event) => {
      if (!root.current?.contains(e.target as Node)) setCursor(null);
    };
    document.addEventListener("pointerdown", outside);
    document.addEventListener("focusin", outside);
    return () => {
      document.removeEventListener("pointerdown", outside);
      document.removeEventListener("focusin", outside);
    };
  }, [open]);

  useEffect(() => {
    if (cursor) root.current?.querySelector<HTMLButtonElement>('[data-day][tabindex="0"]')?.focus();
  }, [cursor]);

  function close() {
    setCursor(null);
    trigger.current?.focus();
  }
  function choose(day: string) {
    onChange(day);
    close();
  }

  return (
    <div className="relative" ref={root} onKeyDown={e => {
      if (open && e.key === "Escape") { e.stopPropagation(); close(); }
    }}>
      <button type="button" ref={trigger} aria-label={label + "，" + (value || placeholder)}
        aria-expanded={open} aria-haspopup="dialog" aria-controls={open ? id : undefined}
        onClick={() => setCursor(open ? null : value ? new Date(value + "T00:00:00") : now)}
        className={BASE_FIELD_CLASSES + " flex h-9 items-center gap-2 px-3 text-sm tabular-nums"}>
        <CalendarDays size={16} className="text-slate-500 dark:text-slate-400" />
        {value || placeholder}
        <ChevronDown size={15} className={open ? "rotate-180 text-cyan-500" : "text-slate-400"} />
      </button>
      {cursor && <div id={id} role="dialog" aria-label={label}
        className="absolute right-0 z-40 mt-1.5 w-72 max-w-[calc(100vw-4.5rem)] rounded-xl border border-slate-200 bg-white p-3 text-slate-800 shadow-xl shadow-slate-900/10 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200 dark:shadow-black/50">
        <div className="mb-2 flex items-center justify-between">
          <button type="button" aria-label="上个月" className={control} onClick={() => setCursor(new Date(year, month - 1, 1))}><ChevronLeft size={16} /></button>
          <strong className="text-sm" aria-live="polite">{year} 年 {month + 1} 月</strong>
          <button type="button" aria-label="下个月" className={control} disabled={localDay(new Date(year, month + 1, 1)) > today}
            onClick={() => setCursor(new Date(year, month + 1, 1))}><ChevronRight size={16} /></button>
        </div>
        <div className="grid grid-cols-7 gap-y-1 text-center text-xs tabular-nums">
          {Array.from("一二三四五六日", d => <span className="py-1 text-slate-500 dark:text-slate-400" key={d}>{d}</span>)}
          {Array.from({ length: days }, (_, i) => {
            const day = localDay(new Date(year, month, i + 1));
            return <button type="button" key={day} data-day={day} aria-label={day}
              aria-pressed={day === value} aria-current={day === today ? "date" : undefined}
              tabIndex={i + 1 === cursor.getDate() ? 0 : -1} disabled={day > today}
              style={i === 0 ? { gridColumnStart: offset + 1 } : undefined}
              onClick={() => choose(day)}
              onKeyDown={e => {
                const step = daySteps[e.key];
                if (!step) return;
                e.preventDefault();
                const next = new Date(year, month, i + 1 + step);
                if (next <= now) setCursor(next);
              }}
              className={"mx-auto h-8 w-full max-w-8 rounded-lg focus-visible:outline-cyan-500 disabled:opacity-30 " +
                (day === value ? "bg-cyan-700 font-semibold text-white dark:bg-cyan-400 dark:text-slate-950" :
                  "enabled:hover:bg-slate-100 aria-[current=date]:font-bold aria-[current=date]:text-cyan-700 dark:enabled:hover:bg-slate-800 dark:aria-[current=date]:text-cyan-300")}>
              {i + 1}
            </button>;
          })}
        </div>
        <div className="mt-2 flex items-center justify-between border-t border-slate-200 pt-2 dark:border-slate-800">
          <button type="button" className={control + " text-cyan-700 dark:text-cyan-300"} onClick={() => choose("")}>{resetLabel}</button>
          <button type="button" className={control} onClick={() => choose(today)}>今天</button>
        </div>
      </div>}
    </div>
  );
}
