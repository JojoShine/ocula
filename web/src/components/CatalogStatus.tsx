import type { CveSyncStatus } from "@/lib/intel-status";
import { useEffect, useRef, useState } from "react";
import { useEngineStatus } from "./useEngineStatus";
import { apiFetch, formatDateTime } from "@/lib/ui-types";

type SyncState = { progress: string | null; error: string | null; cve: CveSyncStatus | null };
const path = "/api/v1/devices/audit";

export function CatalogStatus({ cve: initial, admin, busy, onSynced }: {
  cve: CveSyncStatus | null; admin?: boolean; busy?: boolean; onSynced?: () => void;
}) {
  const [starting, setStarting] = useState(false);
  const [running, setRunning] = useState(false);
  const [error, setError] = useState("");
  const { data, load, refreshError } = useEngineStatus<SyncState>(path + "?syncStatus=1", running ? 3000 : 30000);
  const cve = data?.cve?.lastSyncAt && (!initial?.lastSyncAt || data.cve.lastSyncAt > initial.lastSyncAt) ? data.cve : initial;
  const active = useRef(false);
  useEffect(() => {
    if (!data) return;
    const finished = active.current && !data.progress;
    active.current = !!data.progress;
    setRunning(active.current);
    if (finished) onSynced?.();
  }, [data, onSynced]);

  async function start() {
    setStarting(true);
    setError("");
    try {
      await apiFetch(path, { method: "POST", body: JSON.stringify({ action: "syncOnline", background: true }) });
      active.current = true;
      await load();
    } catch (e) {
      setError(e instanceof Error ? e.message : "未能启动同步");
    } finally {
      setStarting(false);
    }
  }

  const checks = cve?.lastSyncDetails;
  const status = cve?.lastSyncStatus;
  const result = status === "ok" ? "成功" : status === "partial" ? "部分成功" : status === "failed" ? "失败" : "尚未同步";
  const rows = [
    ["NVD", checks?.nvd.keyUsed ? "按组件核对 CVE · 已用密钥" : "按组件核对 CVE", checks && (checks.nvd.completed
      ? `查到 ${checks.nvd.completed}/${checks.nvd.total} 个组件的结果 · ${checks.nvd.rules} 条规则` : "查询失败")],
    ["OSV", "按 Docker、MinIO 版本查询", checks && (checks.osv.error ? "查询失败" : !checks.osv.queried
      ? "无适用版本，跳过查询" : `已查 ${checks.osv.queried} 个版本 · ${checks.osv.rules} 条规则`)],
    ["CISA KEV", "标记已被利用的漏洞", checks && (checks.cisa.error ? "清单获取失败"
      : `${checks.cisa.version && "版本 " + checks.cisa.version + " · "}${checks.cisa.entries} 条清单记录`)],
  ];
  return <section aria-label="漏洞库同步" className="space-y-2 text-sm">
    <div className="flex flex-wrap items-baseline gap-x-3 gap-y-1">
      <h3 className="font-semibold">漏洞库同步</h3>
      <span className="text-xs text-slate-500 dark:text-slate-400">
        {cve?.autoSync === false ? "自动同步已暂停" : `每 ${cve?.syncIntervalHours ?? 24} 小时`}
      </span>
      <span className={status === "partial" || status === "failed" ? "text-amber-600 dark:text-amber-400" : ""}>
        {cve?.lastSyncAt && <>上次同步 <span className="whitespace-nowrap">{formatDateTime(cve.lastSyncAt)}</span> · </>}{result}
      </span>
      {admin && <button type="button" disabled={busy || starting || running}
        className="ml-auto rounded-lg border border-cyan-600 px-3 py-1.5 text-xs font-medium text-cyan-700 hover:bg-cyan-50 disabled:opacity-60 dark:text-cyan-300 dark:hover:bg-cyan-950"
        onClick={() => void start()}>{starting || running ? "同步中…" : "立即同步"}</button>}
    </div>
    {data?.progress && <p role="status" className="text-xs text-cyan-700 dark:text-cyan-300">{data.progress} · 可离开页面</p>}
    {(error || refreshError || data?.error) && <p role="alert" className="text-xs text-amber-600 dark:text-amber-400">{error || refreshError || data?.error}</p>}
    <ul className="divide-y divide-slate-200 dark:divide-slate-800">
      {rows.map(([name, purpose, detail]) => <li key={name} className="grid items-baseline gap-x-3 gap-y-1 py-2 sm:grid-cols-[6rem_13rem_1fr]">
        <strong className="font-medium">{name}</strong>
        <span className="text-xs text-slate-500 dark:text-slate-400">{purpose}</span>
        <span>{detail ?? (cve?.lastSyncAt ? "暂无分项记录" : "待同步")}</span>
      </li>)}
    </ul>
    {cve?.lastSyncAt && !checks && <p className="text-xs leading-5">上次同步只保存了汇总结果。下次在线同步后可查看各来源明细。</p>}
    {cve?.lastSyncError && <p className="break-words text-xs leading-5 text-amber-700 dark:text-amber-400">{cve.lastSyncError}</p>}
  </section>;
}
