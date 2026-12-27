"use client";

import { useEffect, useRef, useState } from "react";
import { AlertTriangle, ChevronDown, Clock, Cpu, Database, RefreshCw, RotateCcw, Search, Server, ShieldAlert, ShieldCheck, Upload } from "lucide-react";
import { apiFetch, formatDateTime, type PaginationMeta } from "@/lib/ui-types";
import { useReadOnly } from "@/lib/read-only";
import { appPath } from "@/lib/app-path";
import { systemLabel } from "@/lib/host-metrics";
import type { AdvisoryCategory, AdvisorySeverity, HostAdvisory, HostAdvisoryGroup, HostAdvisorySummary, HostSoftwareAudit } from "@/lib/host-advisories";
import { Input } from "./ui/Input";
import { Pagination, usePageData } from "./ui/Pagination";
import { Select } from "./ui/Select";

const panel = "rounded-xl border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-slate-900";
const muted = "text-xs leading-5 text-slate-500 dark:text-slate-400";
const button = "inline-flex items-center gap-1.5 rounded-lg border border-slate-300 px-3 py-2 text-xs hover:border-cyan-500 disabled:opacity-50 dark:border-slate-700";
const primary = "inline-flex items-center gap-1.5 rounded-lg bg-cyan-700 px-3 py-2 text-xs font-medium text-white hover:bg-cyan-600 disabled:opacity-50";

const severityStyle: Record<AdvisorySeverity, { label: string; cls: string }> = {
  critical: { label: "严重", cls: "bg-rose-500/15 text-rose-700 dark:text-rose-300" },
  high: { label: "高危", cls: "bg-rose-500/10 text-rose-600 dark:text-rose-300" },
  medium: { label: "中危", cls: "bg-amber-500/15 text-amber-700 dark:text-amber-300" },
  low: { label: "提示", cls: "bg-slate-500/15 text-slate-700 dark:text-slate-300" },
};

const categoryLabel: Record<AdvisoryCategory, string> = {
  os: "操作系统",
  kernel: "内核",
  firmware: "固件与微码",
  base: "基础安全组件",
  middleware: "宿主机中间件",
  container: "容器中间件",
};

interface AuditRow {
  id: string;
  sshId: string | null;
  canAudit: boolean;
  paused: boolean;
  lastError: string | null;
  name: string;
  host: string;
  source: string;
  tags: string[];
  osId: string;
  osName: string;
  osVersion: string;
  kernel: string;
  audit: HostSoftwareAudit | null;
  summary: HostAdvisorySummary;
}

interface CatalogMeta {
  vendorSources: { name: string; url: string; checkedAt?: string; snapshot: string }[];
  version: string;
  updatedAt: string;
  sources: string[];
  cveCount: number;
  kevCount: number;
  custom: boolean;
  autoSync: boolean;
  syncIntervalHours: number;
  lastSyncAt: string | null;
  lastSyncStatus: string | null;
  lastSyncError: string | null;
  syncing: boolean;
}

interface AuditResponse {
  catalog: CatalogMeta;
  stats: {
    hostsTotal: number;
    hostsWithRisk: number;
    criticalHighHosts: number;
    firmwareHosts: number;
    middlewareHosts: number;
    cveHosts: number;
    auditedHosts: number;
  };
  pagination: PaginationMeta;
  rows: AuditRow[];
}

function AdvisoryGroup({ hostId, group }: { hostId: string; group: HostAdvisoryGroup }) {
  const [open, setOpen] = useState(false);
  const severity = severityStyle[group.severity];
  const label = [
    group.cves > 0 && `${group.cves} 条 CVE`,
    group.suggestions > 0 && `${group.suggestions} 条升级建议`,
  ].filter(Boolean).join(" · ");
  return <div>
    <button type="button" aria-expanded={open} onClick={() => setOpen(!open)}
      className="flex w-full flex-wrap items-center gap-2 rounded-lg px-2 py-3 text-left text-xs hover:bg-slate-50 dark:hover:bg-slate-800/60">
      <ChevronDown size={15} aria-hidden className={open ? "text-cyan-600" : "-rotate-90 text-slate-500"} />
      <span className={"rounded px-2 py-0.5 font-medium " + severity.cls}>{severity.label}</span>
      <strong className="break-all">{group.component}</strong>
      <span className={muted}>{categoryLabel[group.category]}</span>
      <span className="min-w-0 break-all font-mono">{group.currentVersion}</span>
      {group.cves > 0 && /-\d+ubuntu|\.ky10|\.el\d+/i.test(group.currentVersion) && <span className={muted}>待核实回补</span>}
      {group.kev && <span className="rounded bg-rose-600 px-1.5 py-0.5 text-white">在野利用</span>}
      <span className="ml-auto font-medium text-cyan-700 dark:text-cyan-300">{label}</span>
    </button>
    {open && <AdvisoryDetails hostId={hostId} group={group} />}
  </div>;
}

type AdvisoryPage = { rows: HostAdvisory[]; pagination: PaginationMeta };

function AdvisoryDetails({ hostId, group }: { hostId: string; group: HostAdvisoryGroup }) {
  const [page, setPage] = useState(1);
  const [data, setData, loading] = usePageData<AdvisoryPage>(page, hostId, group.id, group.cves, group.suggestions);
  const [error, setError] = useState("");
  const [retry, setRetry] = useState(0);
  useEffect(() => {
    const controller = new AbortController();
    const params = new URLSearchParams({ hostId, group: group.id, page: String(page) });
    setError("");
    apiFetch<AdvisoryPage>("/api/v1/devices/audit?" + params, {
      signal: controller.signal, cache: "no-store",
    }).then(res => {
      if (!controller.signal.aborted) setData(res);
    }).catch(e => {
      if (!controller.signal.aborted) setError(e instanceof Error ? e.message : "加载风险明细失败");
    });
    return () => controller.abort();
  }, [hostId, group.id, page, retry, setData]);

  if (error) return <p className="flex items-center gap-2 py-2 text-xs text-rose-500" role="alert">
    {error}<button type="button" className={button} onClick={() => setRetry(n => n + 1)}>重试</button>
  </p>;
  if (!data) return <p role="status" className={muted + " p-3"}>正在读取风险明细…</p>;
  const { pagination } = data;
  return <div className="rounded-lg bg-slate-50 px-3 pb-2 dark:bg-slate-950/60">
    {group.cves > 0 && data.rows[0] && <p className="pt-3 pb-1 text-xs leading-5 text-cyan-700 dark:text-cyan-300">处理建议　{data.rows[0].recommendedVersion}</p>}
    <div aria-busy={loading} className="overflow-x-auto aria-busy:opacity-50">
      <table className="w-full text-left text-xs [overflow-wrap:anywhere]">
        <thead className="border-b border-slate-200 text-slate-500 dark:border-slate-800 dark:text-slate-400">
          <tr>
            <th className="w-16 py-2 pr-3 font-medium">级别</th>
            <th className="py-2 pr-3 font-medium">风险与说明</th>
            <th className="w-1/4 py-2 font-medium">{group.cves > 0 ? "上游修复版本" : "处置建议"}</th>
          </tr>
        </thead>
        <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
          {data.rows.map(a => {
            const sev = severityStyle[a.severity];
            return <tr key={a.id} className="align-top">
              <td className="whitespace-nowrap py-2.5 pr-3">
                <span className={"inline-flex rounded px-2 py-0.5 font-medium " + sev.cls}>{sev.label}</span>
              </td>
              <td className="py-2.5 pr-3">
                <div className="font-medium text-slate-800 dark:text-slate-200">{a.title}</div>
                {a.cveIds && a.cveIds.length > 0 && <div className="mt-1 flex flex-wrap items-center gap-1">
                  {a.kev && <span className="inline-flex rounded bg-rose-600 px-1.5 py-0.5 text-[10px] font-semibold text-white">CISA KEV 在野利用</span>}
                  {a.cveIds.filter(cve => !a.title.includes(cve)).map(cve => <span key={cve} className="inline-flex rounded bg-rose-500/10 px-1.5 py-0.5 font-mono text-[10px] font-medium text-rose-700 dark:text-rose-300">{cve}</span>)}
                  {a.cvss !== undefined && <span className="inline-flex rounded bg-slate-100 px-1.5 py-0.5 font-mono text-[10px] text-slate-700 dark:bg-slate-800 dark:text-slate-300">CVSS {a.cvss.toFixed(1)}</span>}
                </div>}
                <div className={muted + " mt-0.5"}>{a.reason}</div>
              </td>
              <td className="py-2.5 font-medium text-cyan-700 dark:text-cyan-300">{group.cves > 0 ? a.upstreamFix ?? "以公告为准" : a.recommendedVersion}</td>
            </tr>;
          })}
        </tbody>
      </table>
    </div>
    {pagination.totalPages > 1 && <Pagination compact {...pagination} page={loading ? page : pagination.page}
      label={group.component + " 风险明细分页"} onPageChange={setPage} />}
  </div>;
}

function AdvisoryTable({
  hostId,
  summary,
  defaultPageSize = 5,
  compact = false,
}: {
  hostId: string;
  summary: HostAdvisorySummary;
  defaultPageSize?: number;
  compact?: boolean;
}) {
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(defaultPageSize);
  const { groups } = summary;
  const total = groups.length;

  const currentPage = Math.min(page, Math.max(1, Math.ceil(total / pageSize)));
  const visible = groups.slice((currentPage - 1) * pageSize, currentPage * pageSize);

  return <div className="space-y-1">
    {!!summary.vendorExclusions?.length && <details className={muted}>
      <summary className="cursor-pointer">厂商公告核对 · 已排除 {summary.vendorExclusions.length} 条</summary>
      <ul className="max-h-48 overflow-y-auto break-words">
        {summary.vendorExclusions.map(x => <li key={x.component + ":" + x.version + ":" + x.cveId}>
          {x.component} {x.version} · {x.cveId} · {x.basis}
        </li>)}
      </ul>
    </details>}
    {!!summary.pendingBackports?.length && <details className={muted}>
      <summary className="cursor-pointer text-amber-700 dark:text-amber-300">回补待核实 · {summary.pendingBackports.length} 个软件包</summary>
      <p>上游版本匹配，缺少发行版修复证据。构建日期不能证明已修复，以下候选项单独列出。</p>
      <ul className="max-h-48 overflow-y-auto break-words">
        {summary.pendingBackports.map(x => <li key={x.component + ":" + x.version}>
          {x.component} {x.version} · {x.cveIds.join("、")}
        </li>)}
      </ul>
    </details>}
    {!total && !summary.pendingBackports?.length && <p className="inline-flex items-center gap-1.5 text-xs text-emerald-700 dark:text-emerald-300">
      <ShieldCheck size={14} />已采集项暂无升级提醒。
    </p>}
    <div className="divide-y divide-slate-200 dark:divide-slate-800">
      {visible.map(group => <AdvisoryGroup key={group.id} hostId={hostId} group={group} />)}
    </div>
    {(total > defaultPageSize || pageSize !== defaultPageSize) && (
      <Pagination
        compact={compact}
        label="漏洞与升级建议分页"
        className="pt-2.5 pb-0"
        page={currentPage}
        pageSize={pageSize}
        pageSizeOptions={[5, 10, 20, 50]}
        total={total}
        onPageChange={setPage}
        onPageSizeChange={size => { setPageSize(size); setPage(1); }}
      />
    )}
  </div>;
}

function ComponentList({ audit }: { audit: HostSoftwareAudit }) {
  const biosInfo = [audit.biosVendor, audit.biosVersion, audit.biosDate].filter(Boolean).join(" · ");
  return <details className="text-xs">
    <summary className="cursor-pointer text-cyan-700 hover:underline dark:text-cyan-300">
      查看硬件固件与已识别组件明细（{audit.components.length} 项 · 盘点于 {formatDateTime(audit.auditedAt)}）
    </summary>
    <div className="mt-2 space-y-2 rounded-lg bg-slate-50 p-3 dark:bg-slate-950/60">
      <div className="flex flex-wrap gap-x-4 gap-y-1 text-slate-700 dark:text-slate-300">
        <span>运行形态：<b>{audit.virtualization && audit.virtualization !== "none" && audit.virtualization !== "unknown" ? `虚拟机 (${audit.virtualization})` : "物理机 / 未知"}</b></span>
        {biosInfo && <span>BIOS/UEFI：<b>{biosInfo}</b></span>}
        {audit.microcode && <span>CPU 微码：<b>{audit.microcode}</b></span>}
        {audit.kernelBuiltAt && <span>内核构建日：<b>{audit.kernelBuiltAt}</b></span>}
        {audit.osUpdateSource && <span>系统安全源：<b>{audit.osUpdateSource === "unavailable" ? "未获取系统更新清单" : `${audit.osUpdateSource}（待装 ${audit.osUpdates?.length ?? 0} 项）`}</b></span>}
      </div>
      {audit.cpuVulnerabilities.length > 0 && <p className="text-amber-700 dark:text-amber-300">
        未缓解 CPU 漏洞：{audit.cpuVulnerabilities.join("；")}
      </p>}
      {audit.components.length > 0 ? <div className="flex flex-wrap gap-1.5">
        {audit.components.map((c, idx) => <span key={`${c.name}-${c.version}-${idx}`}
          className="inline-flex items-center gap-1 rounded border border-slate-200 bg-white px-2 py-0.5 font-mono text-[11px] dark:border-slate-700 dark:bg-slate-900">
          <b>{c.name}</b> {c.version}
          <span className="font-sans text-slate-500 dark:text-slate-400">
            ({c.source === "container" ? `${c.versionSource === "binary" ? "容器内实测" : "镜像标签"} · ${c.detail ?? "容器"}`
              : c.source === "package" ? (c.builtAt ? `系统包·${c.builtAt}` : "系统包") : c.running ? "宿主机·运行中" : "宿主机"}
            {c.patchedCves?.length ? ` · 更新记录含 ${c.patchedCves.length} 个 CVE` : ""})
          </span>
        </span>)}
      </div> : <p className={muted}>未检测到常见中间件与核心系统包。</p>}
    </div>
  </details>;
}

export function HostSoftwareCard({
  hostId,
  sshId,
  canAudit,
  summary,
  audit,
  onAudited,
}: {
  hostId: string;
  sshId?: string;
  canAudit?: boolean;
  summary?: HostAdvisorySummary;
  audit?: HostSoftwareAudit | null;
  onAudited: () => void;
}) {
  const readOnly = useReadOnly();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  async function runAudit() {
    if (!sshId) return;
    setBusy(true);
    setError("");
    try {
      await apiFetch("/api/v1/devices/audit", {
        method: "POST",
        body: JSON.stringify({ action: "auditOne", id: sshId }),
      });
      onAudited();
    } catch (e) {
      setError(e instanceof Error ? e.message : "深度盘点失败");
    } finally {
      setBusy(false);
    }
  }

  return <section className={panel + " space-y-3"}>
    <div className="flex flex-wrap items-center justify-between gap-2">
      <div className="flex flex-wrap items-center gap-2">
        <ShieldAlert size={16} className={summary?.total ? "text-amber-600 dark:text-amber-400" : "text-cyan-600"} />
        <h3 className="font-medium">系统固件与中间件版本审计</h3>
        {summary?.virtualization && <span className="rounded bg-slate-100 px-2 py-0.5 text-xs text-slate-600 dark:bg-slate-800 dark:text-slate-300">{summary.virtualization}</span>}
        {summary && summary.total > 0 && <span className="rounded-full bg-amber-500/15 px-2 py-0.5 text-xs font-medium text-amber-700 dark:text-amber-300">{summary.groupCount} 组升级提醒</span>}
      </div>
      {sshId && !readOnly && <button type="button" className={button} disabled={busy || !canAudit} onClick={() => void runAudit()}>
        <RefreshCw size={13} className={busy ? "animate-spin" : ""} />
        {busy ? "正在只读盘点…" : audit ? "重新深度盘点" : "深度盘点固件与中间件"}
      </button>}
    </div>
    <p className={muted}>
      {sshId
        ? "通过只读 SSH 深度盘点运行程序、系统包和容器版本，结合漏洞库、厂商公告与本机补丁记录核对。"
        : audit
          ? "统一 Agent 定期上报版本清单，控制台结合漏洞库、厂商公告与本机补丁记录核对。"
          : "当前基于探针系统/内核快照评估；将统一 Agent 升级至 v0.5.17+ 后将每 6 小时自动低频上报固件、宿主机中间件与 Docker 容器清单。"}
    </p>
    {error && <p role="alert" className="text-xs text-rose-500">{error}</p>}
    {summary && <AdvisoryTable hostId={hostId} summary={summary} defaultPageSize={10} />}
    {audit && <ComponentList audit={audit} />}
  </section>;
}

export function HostVersionsPanel({
  refresh,
  onSelectHost,
  onAudited,
}: {
  refresh: number;
  onSelectHost: (id: string) => void;
  onAudited: () => void;
}) {
  const readOnly = useReadOnly();
  const [data, setData] = useState<AuditResponse>();
  const [rev, setRev] = useState(0);
  const [filterMode, setFilterMode] = useState<"all" | "risk" | "high" | "cve" | "firmware" | "middleware">("risk");
  const [category, setCategory] = useState("");
  const [q, setQ] = useState("");
  const [appliedQ, setAppliedQ] = useState("");
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(10);
  const [loadingPage, setLoadingPage] = useState(false);
  const listTopRef = useRef<HTMLDivElement>(null);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [batchBusy, setBatchBusy] = useState(false);
  const [catalogBusy, setCatalogBusy] = useState(false);
  const [showImport, setShowImport] = useState(false);
  const [importText, setImportText] = useState("");
  const [notice, setNotice] = useState("");
  const [error, setError] = useState("");

  useEffect(() => {
    const t = setTimeout(() => { setAppliedQ(q.trim()); setPage(1); }, 250);
    return () => clearTimeout(t);
  }, [q]);

  useEffect(() => {
    const c = new AbortController();
    setLoadingPage(true);
    const params = new URLSearchParams({
      page: String(page),
      pageSize: String(pageSize),
      filter: filterMode,
      ...(category ? { category } : {}),
      ...(appliedQ ? { q: appliedQ } : {}),
    });
    apiFetch<AuditResponse>("/api/v1/devices/audit?" + params.toString(), { signal: c.signal, cache: "no-store" })
      .then(res => { if (!c.signal.aborted) { setData(res); setError(""); setLoadingPage(false); } })
      .catch(e => { if (!c.signal.aborted) { setError(e instanceof Error ? e.message : "加载版本风险失败"); setLoadingPage(false); } });
    return () => c.abort();
  }, [refresh, rev, page, pageSize, filterMode, category, appliedQ]);

  async function syncOnline() {
    setCatalogBusy(true); setError(""); setNotice("");
    try {
      const res = await apiFetch<{
        vendorUpdated: number;
        nvdComponents: number;
        nvdRules: number;
        osvRules: number;
        kevCount: number;
        cveCount: number;
        warnings?: string[];
      }>("/api/v1/devices/audit", {
        method: "POST", body: JSON.stringify({ action: "syncOnline" }),
      });
      const warnSuffix = res.warnings?.length ? `（部分告警：${res.warnings.slice(0, 2).join("；")}）` : "";
      setNotice(`已核对 ${res.vendorUpdated}/3 个厂商来源，更新 ${res.nvdRules} 条 NVD CVE、${res.osvRules} 条 OSV 漏洞。当前共 ${res.cveCount} 条 CVE 规则${warnSuffix}。`);
      setRev(v => v + 1);
      onAudited();
    } catch (e) {
      setError(e instanceof Error ? e.message : "在线漏洞库同步失败");
    } finally {
      setCatalogBusy(false);
    }
  }

  async function updateSchedule(autoSync: boolean, syncIntervalHours: number) {
    setCatalogBusy(true); setError(""); setNotice("");
    try {
      await apiFetch("/api/v1/devices/audit", {
        method: "POST",
        body: JSON.stringify({ action: "updateSchedule", autoSync, syncIntervalHours }),
      });
      setNotice(autoSync ? `每 ${syncIntervalHours} 小时同步漏洞库和厂商公告。` : "已暂停漏洞库和厂商公告定时同步。");
      setRev(v => v + 1);
    } catch (e) {
      setError(e instanceof Error ? e.message : "更新自动同步设置失败");
    } finally {
      setCatalogBusy(false);
    }
  }

  async function importCatalog() {
    setError(""); setNotice("");
    let parsedJson: unknown;
    try {
      parsedJson = JSON.parse(importText);
    } catch {
      setError("离线规则包不是合法的 JSON，请检查格式。");
      return;
    }
    setCatalogBusy(true);
    try {
      const res = await apiFetch<{ version: string; cveCount: number }>("/api/v1/devices/audit", {
        method: "POST", body: JSON.stringify({ action: "importCatalog", catalog: parsedJson }),
      });
      setNotice(`已导入离线 CVE 规则包（${res.version}），叠加生效后共 ${res.cveCount} 条 CVE 规则。`);
      setShowImport(false);
      setImportText("");
      setRev(v => v + 1);
      onAudited();
    } catch (e) {
      setError(e instanceof Error ? e.message : "导入离线 CVE 规则包失败");
    } finally {
      setCatalogBusy(false);
    }
  }

  async function resetCatalog() {
    setCatalogBusy(true); setError(""); setNotice("");
    try {
      const res = await apiFetch<{ version: string; cveCount: number }>("/api/v1/devices/audit", {
        method: "POST", body: JSON.stringify({ action: "resetCatalog" }),
      });
      setNotice(`已恢复内置漏洞知识库（v${res.version}，共 ${res.cveCount} 条 CVE 规则）。`);
      setRev(v => v + 1);
      onAudited();
    } catch (e) {
      setError(e instanceof Error ? e.message : "恢复内置规则库失败");
    } finally {
      setCatalogBusy(false);
    }
  }

  function onImportFile(e: React.ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => setImportText(String(reader.result ?? ""));
    reader.readAsText(file);
  }

  async function auditOne(sshId: string) {
    setBusyId(sshId); setError(""); setNotice("");
    try {
      await apiFetch("/api/v1/devices/audit", { method: "POST", body: JSON.stringify({ action: "auditOne", id: sshId }) });
      setRev(v => v + 1);
      onAudited();
    } catch (e) {
      setError(e instanceof Error ? e.message : "单机盘点失败");
    } finally {
      setBusyId(null);
    }
  }

  async function auditAll() {
    setBatchBusy(true); setError(""); setNotice("");
    try {
      const res = await apiFetch<{ total: number; audited: number; failed: number; failedHosts?: string[] }>("/api/v1/devices/audit", {
        method: "POST", body: JSON.stringify({ action: "auditAll" }),
      });
      setNotice(`批量只读盘点完成：成功 ${res.audited} / ${res.total} 台` + (res.failed ? `，失败 ${res.failed} 台（${(res.failedHosts ?? []).join("、")}）` : "") + "。");
      setRev(v => v + 1);
      onAudited();
    } catch (e) {
      setError(e instanceof Error ? e.message : "批量盘点失败");
    } finally {
      setBatchBusy(false);
    }
  }

  const pagedRows = data?.rows ?? [];
  const totalRows = data?.pagination.total ?? pagedRows.length;
  const currentPage = data?.pagination.page ?? page;

  function turnPage(next: number) {
    setPage(next);
    listTopRef.current?.scrollIntoView({ behavior: "smooth", block: "nearest" });
  }

  return <div className="space-y-4 text-sm">
    {data?.catalog && <div className={panel + " space-y-3"}>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="space-y-1 text-xs">
          <div className="flex flex-wrap items-center gap-2">
            <Database size={15} className="text-cyan-600" />
            <span className="font-medium text-slate-900 dark:text-slate-100">CVE 漏洞库与厂商公告</span>
            <span className="rounded bg-cyan-500/10 px-2 py-0.5 font-mono text-[11px] text-cyan-700 dark:text-cyan-300">v{data.catalog.version}</span>
            <span className="rounded bg-slate-100 px-2 py-0.5 text-slate-700 dark:bg-slate-800 dark:text-slate-300">{data.catalog.cveCount} 条 CVE</span>
            {data.catalog.kevCount > 0 && <span className="rounded bg-rose-500/15 px-2 py-0.5 font-medium text-rose-700 dark:text-rose-300">{data.catalog.kevCount} 条 CISA KEV 在野利用</span>}
            {data.catalog.syncing && <span className="rounded bg-cyan-500/15 px-2 py-0.5 text-cyan-700 dark:text-cyan-300">后台同步中…</span>}
          </div>
          <div className={muted + " flex flex-wrap items-center gap-x-3 gap-y-1"}>
            <span>来源：{data.catalog.sources.join(" / ")}</span>
            <span className="inline-flex items-center gap-1">
              <Clock size={12} />
              {data.catalog.lastSyncAt
                ? `最近在线同步 ${formatDateTime(data.catalog.lastSyncAt)}（${data.catalog.lastSyncStatus === "ok" ? "成功" : data.catalog.lastSyncStatus === "partial" ? "部分完成" : "失败"}）`
                : "尚无在线同步记录"}
            </span>
            {data.catalog.lastSyncError && <span className="text-amber-600 dark:text-amber-400">备注：{data.catalog.lastSyncError}</span>}
          </div>
          <div className={muted + " flex flex-wrap gap-x-3 gap-y-1"}>
            {data.catalog.vendorSources.map(s => <span key={s.name}>
              <a className="text-cyan-700 hover:underline dark:text-cyan-300" href={s.url} target="_blank" rel="noreferrer">{s.name}</a>
              {s.checkedAt ? " · 数据核对于 " + formatDateTime(s.checkedAt) : " · 内置快照 " + s.snapshot}
            </span>)}
          </div>
        </div>
        {!readOnly && <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            className={button}
            disabled={catalogBusy}
            onClick={() => void updateSchedule(!data.catalog.autoSync, data.catalog.syncIntervalHours)}
          >
            <Clock size={13} />
            {data.catalog.autoSync ? "定时同步：已开启" : "定时同步：已暂停"}
          </button>
          <Select
            className="w-28"
            ariaLabel="自动同步周期"
            value={String(data.catalog.syncIntervalHours)}
            onChange={v => void updateSchedule(data.catalog.autoSync, Number(v))}
            options={[
              { value: "6", label: "每 6 小时" },
              { value: "12", label: "每 12 小时" },
              { value: "24", label: "每 24 小时" },
              { value: "72", label: "每 3 天" },
              { value: "168", label: "每 7 天" },
            ]}
          />
          <button type="button" className={primary} disabled={catalogBusy || data.catalog.syncing} onClick={() => void syncOnline()}>
            <RefreshCw size={13} className={catalogBusy || data.catalog.syncing ? "animate-spin" : ""} />
            {catalogBusy || data.catalog.syncing ? "正在同步在线库…" : "立即同步在线漏洞库"}
          </button>
          <a className={button} download href={appPath("/api/v1/devices/audit?export=catalog")}>导出离线库</a>
          <button type="button" className={button} disabled={catalogBusy} onClick={() => setShowImport(v => !v)}>
            <Upload size={13} />{showImport ? "收起导入" : "导入离线库"}
          </button>
          {data.catalog.custom && <button type="button" className={button} disabled={catalogBusy} onClick={() => void resetCatalog()}>
            <RotateCcw size={13} />重置兜底库
          </button>}
        </div>}
      </div>
      {showImport && <div className="space-y-2 rounded-lg border border-slate-200 bg-slate-50 p-3 dark:border-slate-800 dark:bg-slate-950/60">
        <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
          <span className="font-medium">仅导入可信 JSON。将替换已保存的 CVE 库，叠加内置规则，并更新包中包含的厂商数据。</span>
          <label className="cursor-pointer text-cyan-700 hover:underline dark:text-cyan-300">
            选择 JSON 文件
            <input type="file" accept=".json,application/json" className="hidden" onChange={onImportFile} />
          </label>
        </div>
        <textarea
          rows={4}
          value={importText}
          onChange={e => setImportText(e.target.value)}
          placeholder='{"version":"2026.12.26","updatedAt":"2026-12-26T00:00:00Z","sources":["Custom"],"cves":[{"cveId":"CVE-2026-99999","component":"nginx","severity":"high","cvss":7.5,"ranges":[{"maxExclusive":"1.28.0"}],"fixedVersion":"1.28.0+","title":"示例漏洞","summary":"说明"}]}'
          className="w-full rounded-lg border border-slate-300 bg-white p-2 font-mono text-xs dark:border-slate-700 dark:bg-slate-900"
        />
        <div className="flex items-center justify-end gap-2">
          <button type="button" className={button} onClick={() => setShowImport(false)}>取消</button>
          <button type="button" className={primary} disabled={catalogBusy || !importText.trim()} onClick={() => void importCatalog()}>
            {catalogBusy ? "导入中…" : "确认导入并生效"}
          </button>
        </div>
      </div>}
    </div>}

    <div className="grid grid-cols-2 gap-3 lg:grid-cols-5">
      {([
        ["cve", "命中 CVE 主机", data?.stats.cveHosts, "匹配到已知高危/中危 CVE 编号", "text-rose-600 dark:text-rose-400"],
        ["high", "高危 / 已停服主机", data?.stats.criticalHighHosts, "建议优先安排迁移或升级", "text-rose-600 dark:text-rose-400"],
        ["risk", "存在升级提醒主机", data?.stats.hostsWithRisk, `共纳管 ${data?.stats.hostsTotal ?? "—"} 台主机`, "text-amber-600 dark:text-amber-400"],
        ["middleware", "中间件/容器版本风险", data?.stats.middlewareHosts, `固件/微码提示 ${data?.stats.firmwareHosts ?? 0} 台`, "text-cyan-700 dark:text-cyan-300"],
        ["all", "已完成深度盘点", data?.stats.auditedHosts, "SSH 每日自动低频盘点 + Agent 上报", ""],
      ] as const).map(([key, label, count, hint, tone]) => <button key={key} type="button"
        onClick={() => { setFilterMode(key); setPage(1); }}
        className={panel + " space-y-1 text-left transition hover:border-cyan-500 " + (filterMode === key ? "border-cyan-600 ring-1 ring-inset ring-cyan-600" : "")}>
        <span className={muted}>{label}</span>
        <strong className={"block text-2xl tabular-nums " + tone}>{count ?? "—"}</strong>
        <span className={muted}>{hint}</span>
      </button>)}
    </div>

    <div ref={listTopRef} className={panel + " space-y-3"}>
      <div className="flex flex-wrap items-center gap-2">
        <Select className="w-44" ariaLabel="风险类型" value={category} onChange={v => { setCategory(v); setPage(1); }} options={[
          { value: "", label: "全部风险类型" },
          { value: "os", label: "操作系统停服" },
          { value: "kernel", label: "内核版本" },
          { value: "firmware", label: "固件与 CPU 微码" },
          { value: "base", label: "基础安全组件" },
          { value: "middleware", label: "宿主机中间件" },
          { value: "container", label: "Docker 容器镜像" },
        ]} />
        <Input leftIcon={<Search size={15} />} containerClassName="min-w-48 flex-1" placeholder="搜索主机、IP、Nginx、Node、CentOS、麒麟、CVE"
          value={q} onChange={e => { setQ(e.target.value); setPage(1); }} />
        {!readOnly && <button type="button" className={primary} disabled={batchBusy} onClick={() => void auditAll()}>
          <RefreshCw size={14} className={batchBusy ? "animate-spin" : ""} />
          {batchBusy ? "正在全量只读盘点…" : "批量深度盘点（只读 SSH）"}
        </button>}
      </div>
      <p className={muted}>
        操作系统与内核风险基于现有快照即时识别；SSH 主机支持每日自动低频巡检与手工「批量深度盘点」（自动追踪监听进程 <code>/proc/&lt;pid&gt;/exe</code> 与常见非默认 PATH 路径的 Nginx/OpenResty/Node/Redis/PostgreSQL/MySQL/MinIO/JDK 及 Docker 容器），统一 Agent 主机（v0.5.17+）每 6 小时自动上报同结构清单。
      </p>
      {notice && <p role="status" className="text-xs text-emerald-700 dark:text-emerald-300">{notice}</p>}
      {error && <p role="alert" className="text-xs text-rose-500">{error}</p>}
    </div>

    {!data ? !error && <p className={panel}>正在汇总主机版本与固件风险…</p> :
      !pagedRows.length ? <p className={panel + " text-center text-slate-500"}>{loadingPage ? "正在加载…" : "当前筛选下暂无匹配主机。"}</p> :
      <>
        <div aria-busy={loadingPage} className="space-y-3">
          {pagedRows.map(r => <article key={r.id} className={panel + " space-y-3"}>
            <div className="flex flex-wrap items-start justify-between gap-2">
              <div className="space-y-1">
                <div className="flex flex-wrap items-center gap-2">
                  <Server size={16} className="text-cyan-600" />
                  <strong className="text-base">{r.name}</strong>
                  <span className="font-mono text-xs text-slate-500 dark:text-slate-400">{r.source}</span>
                  {r.summary.virtualization && <span className="rounded bg-slate-100 px-2 py-0.5 text-xs text-slate-600 dark:bg-slate-800 dark:text-slate-300">{r.summary.virtualization}</span>}
                  {r.summary.total > 0 ? <span className={"inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-xs font-medium " + (r.summary.highest === "critical" || r.summary.highest === "high" ? "bg-rose-500/10 text-rose-700 dark:text-rose-300" : "bg-amber-500/15 text-amber-700 dark:text-amber-300")}>
                    <AlertTriangle size={12} />{r.summary.groupCount} 组升级提醒
                  </span> : <span className={muted}>
                    {r.summary.pendingBackports?.length ? "回补待核实" : r.audit ? "暂无升级提醒" : "尚未盘点"}
                  </span>}
                </div>
                <div className={muted + " flex flex-wrap items-center gap-x-3 gap-y-1"}>
                  <span>{systemLabel({ osId: r.osId, osName: r.osName, osVersion: r.osVersion })}</span>
                  <span className="inline-flex items-center gap-1"><Cpu size={13} />{r.kernel || "内核未采集"}</span>
                  <span>{r.audit ? `最近深度盘点 ${formatDateTime(r.audit.auditedAt)}` : r.sshId ? "尚未深度盘点中间件与固件" : "等待统一 Agent (v0.5.17+) 自动上报组件与固件"}</span>
                </div>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                {r.sshId && !readOnly && <button type="button" className={button} disabled={!r.canAudit || busyId === r.sshId || batchBusy}
                  onClick={() => void auditOne(r.sshId!)}>
                  <RefreshCw size={13} className={busyId === r.sshId ? "animate-spin" : ""} />
                  {busyId === r.sshId ? "盘点中…" : r.audit ? "重新盘点" : "深度盘点"}
                </button>}
                <button type="button" className={button} onClick={() => onSelectHost(r.id)}>查看主机详情</button>
              </div>
            </div>
            <AdvisoryTable hostId={r.id} summary={r.summary} defaultPageSize={5} compact />
            {r.audit && <ComponentList audit={r.audit} />}
          </article>)}
        </div>
        <Pagination
          label="版本与固件风险分页"
          page={currentPage}
          pageSize={pageSize}
          pageSizeOptions={[10, 20, 50]}
          total={totalRows}
          onPageChange={turnPage}
          onPageSizeChange={size => { setPageSize(size); setPage(1); }}
        />
      </>}
  </div>;
}
