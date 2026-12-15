"use client";

import { useId, useLayoutEffect, useRef, useState, type ReactNode } from "react";
import { TriangleAlert, X } from "lucide-react";

interface Confirmation {
  title: string;
  target: string;
  description: string;
  confirmLabel: string;
  onConfirm: () => void;
}

export function ConfirmDialog({ title, target, description, confirmLabel, onConfirm, onDismiss }: Confirmation & { onDismiss: () => void }) {
  const ref = useRef<HTMLDialogElement>(null);
  const cancel = useRef<HTMLButtonElement>(null);
  const id = useId();

  useLayoutEffect(() => {
    const dialog = ref.current!;
    dialog.showModal();
    cancel.current?.focus({ preventScroll: true });
    return () => dialog.close();
  }, []);

  const focus = "focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-cyan-500";
  return (
    <dialog
      ref={ref}
      aria-labelledby={id}
      aria-describedby={id+"-message"}
      onCancel={e => { e.preventDefault(); onDismiss(); }}
      onKeyDown={e => { if (e.key === "Escape") e.stopPropagation(); }}
      onClick={e => { e.stopPropagation(); if (e.target === e.currentTarget) onDismiss(); }}
      className="m-auto max-h-[90dvh] w-[calc(100%-2rem)] max-w-md overflow-auto rounded-2xl border border-slate-200 bg-white p-0 text-left text-slate-900 shadow-2xl backdrop:bg-slate-950/65 backdrop:backdrop-blur-sm dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100"
    >
      <div className="p-5 sm:p-6">
        <div className="flex items-center gap-3">
          <span className="rounded-xl bg-rose-50 p-2.5 text-rose-600 dark:bg-rose-950/70 dark:text-rose-300"><TriangleAlert size={20}/></span>
          <h2 id={id} className="flex-1 text-base font-semibold">{title}</h2>
          <button type="button" aria-label="关闭对话框" onClick={onDismiss} className={focus+" rounded-lg p-2 text-slate-500 hover:bg-slate-100 dark:text-slate-400 dark:hover:bg-slate-800"}><X size={17}/></button>
        </div>
        <div id={id+"-message"} className="mt-4 space-y-3 text-sm">
          <p className="break-all rounded-lg bg-slate-100 px-3 py-2.5 font-mono font-medium dark:bg-slate-800">{target}</p>
          <p className="whitespace-normal break-words leading-6 text-slate-600 dark:text-slate-300">{description}</p>
        </div>
        <div className="mt-6 flex flex-wrap justify-end gap-3 text-sm font-medium">
          <button ref={cancel} type="button" onClick={onDismiss} className={focus+" min-h-9 rounded-lg border border-slate-300 px-4 hover:bg-slate-100 dark:border-slate-600 dark:hover:bg-slate-800"}>取消</button>
          <button type="button" onClick={() => { onDismiss(); onConfirm(); }} className={focus+" min-h-9 rounded-lg bg-rose-600 px-4 text-white hover:bg-rose-700"}>{confirmLabel}</button>
        </div>
      </div>
    </dialog>
  );
}

export function ConfirmButton({ children, disabled, compact, ...confirmation }: Confirmation & {
  children: ReactNode; disabled?: boolean; compact?: boolean;
}) {
  const [open, setOpen] = useState(false);
  return <>
    <button type="button" disabled={disabled} onClick={() => setOpen(true)}
      className={"inline-flex items-center justify-center gap-1 rounded-lg border border-rose-300 font-medium text-rose-700 hover:bg-rose-50 focus-visible:ring-2 focus-visible:ring-rose-500 disabled:opacity-50 dark:border-rose-900 dark:text-rose-300 dark:hover:bg-rose-950/60 " +
        (compact ? "px-2.5 py-1 text-xs" : "px-3 py-2 text-sm")}>
      {children}
    </button>
    {open && <ConfirmDialog {...confirmation} onDismiss={() => setOpen(false)}/>}
  </>;
}
