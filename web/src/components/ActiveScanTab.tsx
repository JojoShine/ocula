"use client";

import React, { useCallback, useEffect, useRef, useState } from "react";
import { AlertTriangle, CheckCircle2, Download, ExternalLink, FileText, Loader2, Play, RefreshCw, ShieldCheck, Square, Terminal } from "lucide-react";
import { ScanScheduleCard } from "@/components/ScanScheduleCard";
import { Pagination } from "@/components/ui/Pagination";
import { TermTooltip } from "@/components/ui/TermTooltip";
import { appPath } from "@/lib/app-path";
import { apiFetch, formatDateTime, formatRelativeTime, type NavTabId, type ScanAuthorizedAssetDTO, type ScanJobDTO, type ScanLogEntryDTO, type ScanProfileId, type ScansListResponse } from "@/lib/ui-types";

export interface ActiveScanTabProps {
  onNavigateTab?: (tab: NavTabId) => void;
  onScanCompleted?: () => void;
}

const PROFILES: { id: ScanProfileId; label: string; desc: string }[] = [
  { id: "exposures", label: "敏感路径暴露", desc: "/.env、/.git、/actuator、Swagger" },
  { id: "headers_cors", label: "安全头与 CORS", desc: "HSTS、CSP、高危跨域配置" },
  { id: "tls", label: "TLS / 证书核验", desc: "证书有效期与弱协议检查" },
  { id: "api_reverify", label: "API 无鉴权复核", desc: "只读 GET/HEAD 复验已知接口" },
  { id: "nuclei_cve", label: "Nuclei CVE 探测", desc: "依赖 Ocula 扫描服务运行环境中的 Nuclei" },
];

const STATUS_META: Record<string, { label: string; cls: string }> = {
  queued: { label: "排队中", cls: "border-slate-300 bg-slate-100 text-slate-700 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-300" },
  running: { label: "扫描中", cls: "border-cyan-300 bg-cyan-50 text-cyan-800 dark:border-cyan-800 dark:bg-cyan-950/60 dark:text-cyan-300" },
  completed: { label: "已完成", cls: "border-emerald-300 bg-emerald-50 text-emerald-800 dark:border-emerald-800 dark:bg-emerald-950/60 dark:text-emerald-300" },
  failed: { label: "失败", cls: "border-rose-300 bg-rose-50 text-rose-800 dark:border-rose-800 dark:bg-rose-950/60 dark:text-rose-300" },
  cancelled: { label: "已中止", cls: "border-amber-300 bg-amber-50 text-amber-800 dark:border-amber-800 dark:bg-amber-950/60 dark:text-amber-300" },
};

export function ActiveScanTab({ onNavigateTab, onScanCompleted }: ActiveScanTabProps) {
  const [jobs, setJobs] = useState<ScanJobDTO[]>([]);
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(10);
  const [total, setTotal] = useState(0);
  const [totalPages, setTotalPages] = useState(1);
  const [assets, setAssets] = useState<ScanAuthorizedAssetDTO[]>([]);
  const [nuclei, setNuclei] = useState<{ available: boolean; path: string | null }>({ available: false, path: null });
  const [scannerRuntime, setScannerRuntime] = useState<ScansListResponse["scannerRuntime"]>();
  const [selectedAssets, setSelectedAssets] = useState<string[]>([]);
  const [selectedProfiles, setSelectedProfiles] = useState<ScanProfileId[]>(PROFILES.map((p) => p.id));
  const [loading, setLoading] = useState(true);
  const [starting, setStarting] = useState(false);
  const [cancellingId, setCancellingId] = useState<string | null>(null);
  const [notice, setNotice] = useState<{ ok: boolean; text: string } | null>(null);
  const [expandedId, setExpandedId] = useState<string | null>(null);
  const [logsMap, setLogsMap] = useState<Record<string, ScanLogEntryDTO[]>>({});
  const [loadingLogId, setLoadingLogId] = useState<string | null>(null);
  const initializedRef = useRef(false);
  const activeIdsRef = useRef<Set<string>>(new Set());

  const loadData = useCallback(async (silent = false) => {
    if (!silent) setLoading(true);
    try {
      const qs = new URLSearchParams({
        page: String(page),
        pageSize: String(pageSize),
      });
      const data = await apiFetch<ScansListResponse>(`/api/v1/scans?${qs.toString()}`);
      setJobs(data.jobs);
      const nextTotal = data.pagination?.total ?? data.total ?? data.jobs.length;
      const nextTotalPages =
        data.pagination?.totalPages ??
        data.totalPages ??
        Math.max(1, Math.ceil(nextTotal / pageSize));
      setTotal(nextTotal);
      setTotalPages(nextTotalPages);
      if (page > nextTotalPages) {
        setPage(nextTotalPages);
      }
      setAssets(data.authorizedAssets);
      setNuclei({ available: data.nucleiAvailable, path: data.nucleiPath });
      setScannerRuntime(data.scannerRuntime);
      if (!initializedRef.current) {
        initializedRef.current = true;
        setSelectedAssets(data.authorizedAssets.map((a) => a.id));
      } else {
        const valid = new Set(data.authorizedAssets.map((a) => a.id));
        setSelectedAssets((prev) => prev.filter((id) => valid.has(id)));
      }
      const prevActive = activeIdsRef.current;
      activeIdsRef.current = new Set(data.jobs.filter((j) => j.status === "queued" || j.status === "running").map((j) => j.id));
      if (data.jobs.some((j) => prevActive.has(j.id) && j.status === "completed")) onScanCompleted?.();
    } catch (err) {
      if (!silent) setNotice({ ok: false, text: err instanceof Error ? err.message : "加载主动自查数据失败" });
    } finally {
      if (!silent) setLoading(false);
    }
  }, [onScanCompleted, page, pageSize]);

  useEffect(() => { void loadData(); }, [loadData]);

  const hasActiveJob = jobs.some((j) => j.status === "queued" || j.status === "running");
  useEffect(() => {
    if (!hasActiveJob) return;
    const timer = window.setInterval(() => { void loadData(true); }, 2500);
    return () => window.clearInterval(timer);
  }, [hasActiveJob, loadData]);

  const handleStartScan = async () => {
    if (starting || !selectedAssets.length || !selectedProfiles.length) return;
    setStarting(true);
    setNotice(null);
    try {
      const { job } = await apiFetch<{ ok: boolean; job: ScanJobDTO }>("/api/v1/scans", {
        method: "POST",
        body: JSON.stringify({ assetIds: selectedAssets, profiles: selectedProfiles }),
      });
      setNotice({ ok: true, text: `已发起主动自查任务（目标 ${job.totalTargets} 个资产），正在后台低频探测…` });
      if (page !== 1) {
        setPage(1);
      } else {
        await loadData(true);
      }
    } catch (err) {
      setNotice({ ok: false, text: err instanceof Error ? err.message : "发起主动自查失败" });
    } finally {
      setStarting(false);
    }
  };

  const handleCancel = async (jobId: string) => {
    setCancellingId(jobId);
    try {
      await apiFetch(`/api/v1/scans/${jobId}/cancel`, { method: "POST" });
      await loadData(true);
    } catch (err) {
      setNotice({ ok: false, text: err instanceof Error ? err.message : "中止任务失败" });
    } finally {
      setCancellingId(null);
    }
  };

  const handleToggleLogs = async (jobId: string) => {
    if (expandedId === jobId) { setExpandedId(null); return; }
    setExpandedId(jobId);
    setLoadingLogId(jobId);
    try {
      const { job } = await apiFetch<{ job: ScanJobDTO }>(`/api/v1/scans/${jobId}`);
      setLogsMap((prev) => ({ ...prev, [jobId]: Array.isArray(job.logsJson) ? job.logsJson : [] }));
    } catch {
      setLogsMap((prev) => ({ ...prev, [jobId]: [] }));
    } finally {
      setLoadingLogId(null);
    }
  };

  return (
    <div className="h-full space-y-4 overflow-y-auto pr-0.5">
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-slate-200 bg-white p-4 shadow-sm dark:border-slate-800 dark:bg-slate-900">
        <div className="flex flex-wrap items-center gap-2">
          <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">受控主动自查</h2>
          <TermTooltip termKey="active_scan" />
          {["仅扫授权资产", "只读 ≤5 QPS", "脱敏落库"].map((tag) => (
            <span key={tag} className="inline-flex items-center gap-1 rounded-md border border-cyan-200 bg-cyan-50 px-2 py-0.5 text-[11px] font-medium text-cyan-800 dark:border-cyan-800/80 dark:bg-cyan-950/60 dark:text-cyan-300"><ShieldCheck className="h-3 w-3" />{tag}</span>
          ))}
        </div>
        <div className="flex items-center gap-2">
          {nuclei.available ? (
            <span title={nuclei.path ?? undefined} className="inline-flex items-center gap-1 rounded-md border border-emerald-300 bg-emerald-50 px-2.5 py-1 text-xs font-medium text-emerald-800 dark:border-emerald-800 dark:bg-emerald-950/60 dark:text-emerald-300"><CheckCircle2 className="h-3.5 w-3.5" />Nuclei 已就绪</span>
          ) : (
            <span className="inline-flex items-center gap-1 rounded-md border border-amber-300 bg-amber-50 px-2.5 py-1 text-xs font-medium text-amber-800 dark:border-amber-800 dark:bg-amber-950/60 dark:text-amber-300"><AlertTriangle className="h-3.5 w-3.5" />扫描服务未检测到 Nuclei</span>
          )}
          <button type="button" onClick={() => void loadData()} className="inline-flex items-center gap-1 rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-100 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700"><RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />刷新</button>
        </div>
      </div>
      {!nuclei.available && (
        <p className="mt-2 text-xs text-slate-600 dark:text-slate-400">
          {scannerRuntime && (
            <>扫描服务运行于 {scannerRuntime.platform === "darwin" ? "macOS" : scannerRuntime.platform === "linux" ? "Linux" : scannerRuntime.platform}（{scannerRuntime.arch === "x64" ? "amd64" : scannerRuntime.arch}）。</>
          )}
          Linux 和 macOS 请在运行扫描服务的机器上配置对应架构的二进制。容器部署时以容器内的运行环境为准。
        </p>
      )}

      {notice && <div className={`rounded-lg border px-3 py-2 text-xs ${notice.ok ? "border-emerald-300 bg-emerald-50 text-emerald-800 dark:border-emerald-800 dark:bg-emerald-950/50 dark:text-emerald-300" : "border-rose-300 bg-rose-50 text-rose-800 dark:border-rose-800 dark:bg-rose-950/50 dark:text-rose-300"}`}>{notice.text}</div>}

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
        <section className="space-y-4 rounded-xl border border-slate-200 bg-white p-4 shadow-sm lg:col-span-7 dark:border-slate-800 dark:bg-slate-900">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">授权扫描目标（{selectedAssets.length}/{assets.length}）</h3>
            {assets.length > 0 && <button type="button" onClick={() => setSelectedAssets(selectedAssets.length === assets.length ? [] : assets.map((a) => a.id))} className="text-xs font-medium text-cyan-700 hover:underline dark:text-cyan-400">{selectedAssets.length === assets.length ? "清空选择" : "全选"}</button>}
          </div>
          {assets.length === 0 ? (
            <div className="flex flex-col items-center justify-center gap-2 rounded-lg border border-dashed border-slate-300 bg-slate-50 px-4 py-6 text-center dark:border-slate-700 dark:bg-slate-950/50">
              <p className="text-xs text-slate-600 dark:text-slate-400">暂无已授权资产，系统仅允许对显式授权的自有资产发起主动探测。</p>
              <button type="button" onClick={() => onNavigateTab?.("assets")} className="inline-flex items-center gap-1 rounded-lg bg-cyan-600 px-3 py-1.5 text-xs font-medium text-white transition-colors hover:bg-cyan-500 active:bg-cyan-700 dark:bg-cyan-600 dark:text-white dark:hover:bg-cyan-500">前往资产台账授权<ExternalLink className="h-3.5 w-3.5" /></button>
            </div>
          ) : (
            <div className="grid max-h-36 grid-cols-1 gap-1.5 overflow-y-auto sm:grid-cols-2">
              {assets.map((asset) => {
                const checked = selectedAssets.includes(asset.id);
                return (
                  <label key={asset.id} className={`flex cursor-pointer items-center gap-2 rounded-lg border px-2.5 py-2 text-xs transition-colors ${checked ? "border-cyan-300 bg-cyan-50/70 dark:border-cyan-800 dark:bg-cyan-950/40" : "border-slate-200 bg-slate-50/60 dark:border-slate-800 dark:bg-slate-950/40"}`}>
                    <input type="checkbox" checked={checked} onChange={() => setSelectedAssets((p) => (p.includes(asset.id) ? p.filter((x) => x !== asset.id) : [...p, asset.id]))} className="h-3.5 w-3.5 accent-cyan-600" />
                    <div className="min-w-0 flex-1"><div className="truncate font-mono font-medium text-slate-900 dark:text-slate-100">{asset.host}</div><div className="truncate text-[11px] text-slate-500 dark:text-slate-400">{asset.serviceName || asset.scanTargetUrl || "默认目标"}</div></div>
                  </label>
                );
              })}
            </div>
          )}

          <div>
            <h4 className="mb-2 text-xs font-semibold text-slate-700 dark:text-slate-300">检测套件</h4>
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
              {PROFILES.map((p) => {
                const on = selectedProfiles.includes(p.id);
                return (
                  <button key={p.id} type="button" onClick={() => setSelectedProfiles((prev) => (prev.includes(p.id) ? prev.filter((x) => x !== p.id) : [...prev, p.id]))} className={`flex items-start gap-2 rounded-lg border px-2.5 py-2 text-left transition-colors ${on ? "border-cyan-400 bg-cyan-50/80 dark:border-cyan-700 dark:bg-cyan-950/50" : "border-slate-200 bg-white hover:bg-slate-50 dark:border-slate-800 dark:bg-slate-950/40 dark:hover:bg-slate-800/50"}`}>
                    <span className={`mt-0.5 h-3.5 w-3.5 shrink-0 rounded border ${on ? "border-cyan-600 bg-cyan-600 dark:border-cyan-400 dark:bg-cyan-400" : "border-slate-300 dark:border-slate-600"}`} />
                    <span className="min-w-0"><span className="block text-xs font-medium text-slate-900 dark:text-slate-100">{p.label}</span><span className="block truncate text-[11px] text-slate-500 dark:text-slate-400">{p.desc}</span></span>
                  </button>
                );
              })}
            </div>
          </div>

          <button type="button" disabled={starting || !selectedAssets.length || !selectedProfiles.length} onClick={() => void handleStartScan()} className="inline-flex w-full items-center justify-center gap-2 rounded-lg bg-cyan-600 px-4 py-2 text-sm font-medium text-white transition-colors hover:bg-cyan-500 active:bg-cyan-700 disabled:cursor-not-allowed disabled:opacity-50 dark:bg-cyan-600 dark:text-white dark:hover:bg-cyan-500">
            {starting ? <Loader2 className="h-4 w-4 animate-spin" /> : <Play className="h-4 w-4" />}<span>{starting ? "正在提交任务..." : "立即发起主动自查"}</span>
          </button>
        </section>

        <div className="lg:col-span-5"><ScanScheduleCard /></div>
      </div>

      <section className="rounded-xl border border-slate-200 bg-white p-4 shadow-sm dark:border-slate-800 dark:bg-slate-900">
        <div className="mb-3 flex items-center justify-between">
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">自查任务历史（{total}）</h3>
          {hasActiveJob && <span className="inline-flex items-center gap-1.5 text-xs text-cyan-600 dark:text-cyan-400"><Loader2 className="h-3.5 w-3.5 animate-spin" />实时轮询中</span>}
        </div>
        {jobs.length === 0 ? <p className="py-8 text-center text-xs text-slate-500 dark:text-slate-400">暂无主动自查任务记录</p> : (
          <div className="space-y-2.5">
            {jobs.map((job) => {
              const meta = STATUS_META[job.status] ?? STATUS_META.queued;
              const isRunning = job.status === "queued" || job.status === "running";
              const isOpen = expandedId === job.id;
              const logs = logsMap[job.id] ?? (Array.isArray(job.logsJson) ? job.logsJson : []);
              return (
                <div key={job.id} className="rounded-lg border border-slate-200 bg-slate-50/70 p-3 dark:border-slate-800 dark:bg-slate-950/50">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-2 text-xs">
                      <span className={`inline-flex items-center gap-1 rounded-md border px-2 py-0.5 font-medium ${meta.cls}`}>{isRunning && <Loader2 className="h-3 w-3 animate-spin" />}{meta.label}</span>
                      <span className="rounded border border-slate-200 bg-white px-1.5 py-0.5 text-[11px] text-slate-600 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-300">{job.trigger === "scheduled" ? "定时" : "手动"}</span>
                      <span className="tabular-nums text-slate-700 dark:text-slate-300">资产 {job.totalTargets} · 请求 {job.requestsSent} · 命中 {job.findingsCount} · 新增事实 {job.newFactsCount}</span>
                      <span className="text-[11px] text-slate-500 dark:text-slate-400" title={formatDateTime(job.createdAt)}>{formatRelativeTime(job.createdAt)}</span>
                    </div>
                    <div className="flex flex-wrap items-center gap-1.5">
                      {isRunning && <button type="button" disabled={cancellingId === job.id} onClick={() => void handleCancel(job.id)} className="inline-flex items-center gap-1 rounded-md border border-rose-300 bg-rose-50 px-2 py-1 text-xs font-medium text-rose-700 hover:bg-rose-100 disabled:opacity-50 dark:border-rose-800 dark:bg-rose-950/60 dark:text-rose-300"><Square className="h-3 w-3" />中止</button>}
                      <button type="button" onClick={() => void handleToggleLogs(job.id)} className="inline-flex items-center gap-1 rounded-md border border-slate-200 bg-white px-2 py-1 text-xs font-medium text-slate-700 hover:bg-slate-100 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200 dark:hover:bg-slate-800"><Terminal className="h-3 w-3" />{isOpen ? "收起日志" : "日志"}</button>
                      <a href={appPath(`/api/v1/scans/${job.id}/report`)} download className="inline-flex items-center gap-1 rounded-md border border-slate-200 bg-white px-2 py-1 text-xs font-medium text-slate-700 hover:bg-slate-100 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200 dark:hover:bg-slate-800"><Download className="h-3 w-3" />导出整改清单 (.md)</a>
                      <button type="button" onClick={() => onNavigateTab?.("facts")} className="inline-flex items-center gap-1 rounded-md border border-cyan-300 bg-cyan-50 px-2 py-1 text-xs font-medium text-cyan-800 hover:bg-cyan-100 dark:border-cyan-800 dark:bg-cyan-950/60 dark:text-cyan-300"><FileText className="h-3 w-3" />查看风险</button>
                    </div>
                  </div>
                  {job.errorMessage && <p className="mt-1.5 text-xs text-rose-600 dark:text-rose-400">错误：{job.errorMessage}</p>}
                  {isOpen && (
                    <div className="mt-2.5 max-h-48 overflow-y-auto rounded-md border border-slate-200 bg-slate-950 p-2.5 font-mono text-[11px] text-slate-200 dark:border-slate-800">
                      {loadingLogId === job.id ? <div className="flex items-center gap-1.5 text-slate-400"><Loader2 className="h-3 w-3 animate-spin" />正在读取步骤日志...</div> : logs.length === 0 ? <div className="text-slate-400">暂无步骤日志</div> : logs.map((e, i) => (
                        <div key={`${e.ts}-${i}`} className="leading-relaxed"><span className="text-slate-500">[{formatDateTime(e.ts)}]</span> <span className={e.level === "error" ? "text-rose-400" : e.level === "warn" ? "text-amber-300" : "text-cyan-400"}>[{e.level}]</span> {e.assetHost && <span className="text-emerald-300">{e.assetHost} </span>}{e.profile && <span className="text-violet-300">({e.profile}) </span>}<span>{e.message}</span></div>
                      ))}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}
        <Pagination
          page={page}
          pageSize={pageSize}
          total={total}
          totalPages={totalPages}
          pageSizeOptions={[10, 20, 50]}
          onPageChange={setPage}
          onPageSizeChange={(n) => {
            setPageSize(n);
            setPage(1);
          }}
          className="mt-3 border-t border-slate-200 pt-3 dark:border-slate-800"
        />
      </section>
    </div>
  );
}

export default ActiveScanTab;
