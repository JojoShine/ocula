"use client";

import React, { useCallback, useEffect, useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  Clock,
  Eye,
  Flame,
  Network,
  RefreshCw,
  RotateCcw,
  Search,
  ShieldAlert,
  ShieldCheck,
  ShieldOff,
  Sparkles,
  X,
} from "lucide-react";
import { EvidenceDetailDrawer } from "@/components/EvidenceDetailDrawer";
import { Input } from "@/components/ui/Input";
import { Pagination } from "@/components/ui/Pagination";
import { Select, type SelectOption } from "@/components/ui/Select";
import { TermTooltip } from "@/components/ui/TermTooltip";
import {
  apiFetch,
  ApiError,
  AUTH_TYPE_LABEL,
  formatDateTime,
  formatRelativeTime,
  getDataTypeLabel,
  SEVERITY_BADGE_CLASS,
  SEVERITY_LABEL,
  type FactEvidenceDTO,
  type FactListItemDTO,
  type PaginationMeta,
} from "@/lib/ui-types";

export interface FactsTabProps {
  initialFactId?: string;
  initialRuleCode?: string;
  onBackToList?: () => void;
  onInspectInGraph?: (context: { assetId?: string; dataType?: string }) => void;
}

interface FactItem extends FactListItemDTO {
  reopenCount?: number;
  assignee?: string | null;
  resolutionNote?: string | null;
}

type EvidenceItem = FactEvidenceDTO;

interface FactDetailDTO extends FactItem {
  rule: FactItem["rule"] & {
    description: string;
    remediation: string;
  };
  evidences: EvidenceItem[];
}

const STATUS_OPTIONS: SelectOption<string>[] = [
  { value: "active", label: "待处置" },
  { value: "", label: "全部状态" },
  { value: "open", label: "待确认 (open)" },
  { value: "reopened", label: "复发 (reopened)" },
  { value: "confirmed", label: "已确认 (confirmed)" },
  { value: "observing", label: "观察中 (observing)" },
  { value: "fixed", label: "已修复 (fixed)" },
  { value: "false_positive", label: "误报 (false_positive)" },
  { value: "accepted", label: "风险接受 (accepted)" },
];

type WhitelistTtlOption = "7" | "30" | "90" | "permanent";

const WHITELIST_TTL_OPTIONS: SelectOption<WhitelistTtlOption>[] = [
  { value: "7", label: "加白 7 天" },
  { value: "30", label: "加白 30 天" },
  { value: "90", label: "加白 90 天" },
  { value: "permanent", label: "加白 长期" },
];

const SEVERITY_FILTER_OPTIONS: SelectOption<string>[] = [
  { value: "", label: "全部严重度" },
  { value: "critical", label: "严重 (critical)" },
  { value: "high", label: "高危 (high)" },
  { value: "medium", label: "中危 (medium)" },
  { value: "low", label: "低危 (low)" },
];

const SOURCE_FILTER_OPTIONS: SelectOption<string>[] = [
  { value: "", label: "全部来源" },
  { value: "passive_traffic", label: "被动流量" },
  { value: "active_probe", label: "主动自查" },
  { value: "both", label: "双重实锤" },
];

const SOURCE_LABEL: Record<string, string> = {
  passive_traffic: "被动流量",
  active_probe: "主动自查",
  both: "双重实锤",
};

const SOURCE_BADGE: Record<string, string> = {
  passive_traffic:
    "bg-slate-100 text-slate-700 border-slate-300 dark:bg-slate-800 dark:text-slate-300 dark:border-slate-700",
  active_probe:
    "bg-cyan-100 text-cyan-800 border-cyan-300 dark:bg-cyan-950/70 dark:text-cyan-300 dark:border-cyan-800",
  both: "bg-amber-100 text-amber-900 border-amber-400 dark:bg-amber-950/80 dark:text-amber-300 dark:border-amber-700",
};

const STATUS_LABEL: Record<string, string> = {
  open: "待确认",
  reopened: "复发",
  confirmed: "已确认",
  observing: "观察中",
  fixed: "已修复",
  false_positive: "误报",
  accepted: "风险接受",
};

const STATUS_BADGE: Record<string, string> = {
  open: "bg-cyan-100 text-cyan-800 border-cyan-300 dark:bg-cyan-950/70 dark:text-cyan-300 dark:border-cyan-800",
  reopened: "bg-fuchsia-100 text-fuchsia-800 border-fuchsia-300 dark:bg-fuchsia-950/70 dark:text-fuchsia-300 dark:border-fuchsia-800",
  confirmed: "bg-rose-100 text-rose-800 border-rose-300 dark:bg-rose-950/70 dark:text-rose-300 dark:border-rose-800",
  observing: "bg-violet-100 text-violet-800 border-violet-300 dark:bg-violet-950/70 dark:text-violet-300 dark:border-violet-800",
  fixed: "bg-emerald-100 text-emerald-800 border-emerald-300 dark:bg-emerald-950/70 dark:text-emerald-300 dark:border-emerald-800",
  false_positive: "bg-slate-100 text-slate-700 border-slate-300 dark:bg-slate-800 dark:text-slate-300 dark:border-slate-700",
  accepted: "bg-amber-100 text-amber-800 border-amber-300 dark:bg-amber-950/70 dark:text-amber-300 dark:border-amber-800",
};

export function FactsTab({
  initialFactId,
  initialRuleCode,
  onBackToList,
  onInspectInGraph,
}: FactsTabProps) {
  const [facts, setFacts] = useState<FactItem[]>([]);
  const [selectedId, setSelectedId] = useState<string | null>(initialFactId ?? null);
  const [loadedDetail, setDetail] = useState<FactDetailDTO | null>(null);
  const detail = loadedDetail?.id === selectedId ? loadedDetail : null;
  const [detailError, setDetailError] = useState<string | null>(null);
  const [statusFilter, setStatusFilter] = useState(initialRuleCode ? "" : "active");
  const [ruleCode, setRuleCode] = useState(initialRuleCode);
  const [severityFilter, setSeverityFilter] = useState("");
  const [sourceFilter, setSourceFilter] = useState("");
  const [search, setSearch] = useState("");
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(20);
  const [total, setTotal] = useState(0);
  const [totalPages, setTotalPages] = useState(1);
  const [evidencePage, setEvidencePage] = useState(1);
  const [evidencePageSize, setEvidencePageSize] = useState(8);
  const [loadingList, setLoadingList] = useState(true);
  const [loadingDetail, setLoadingDetail] = useState(false);
  const [saving, setSaving] = useState(false);
  const [note, setNote] = useState("");
  const [whitelistTtl, setWhitelistTtl] = useState<WhitelistTtlOption>("30");
  const [error, setError] = useState<string | null>(null);
  const [feedback, setFeedback] = useState<{ type: "ok" | "err"; text: string } | null>(null);
  const [selectedEvidenceId, setSelectedEvidenceId] = useState<string | null>(null);

  const loadFacts = useCallback(async () => {
    if (initialFactId) return;
    setLoadingList(true);
    setError(null);
    try {
      const qs = new URLSearchParams();
      qs.set("page", String(page));
      qs.set("pageSize", String(pageSize));
      if (statusFilter) qs.set("status", statusFilter);
      if (ruleCode) qs.set("ruleCode", ruleCode);
      if (severityFilter) qs.set("severity", severityFilter);
      if (sourceFilter) qs.set("source", sourceFilter);
      if (search.trim()) qs.set("search", search.trim());
      const res = await apiFetch<{
        facts: FactItem[];
        total: number;
        page?: number;
        pageSize?: number;
        totalPages?: number;
        pagination?: PaginationMeta;
      }>(`/api/v1/facts?${qs.toString()}`);
      setFacts(res.facts);
      const nextTotal = res.pagination?.total ?? res.total ?? res.facts.length;
      const nextTotalPages =
        res.pagination?.totalPages ??
        res.totalPages ??
        Math.max(1, Math.ceil(nextTotal / pageSize));
      setTotal(nextTotal);
      setTotalPages(nextTotalPages);
      if (page > nextTotalPages) {
        setPage(nextTotalPages);
      }
      setSelectedId((prev) => {
        if (prev && res.facts.some((f) => f.id === prev)) return prev;
        return res.facts[0]?.id ?? null;
      });
    } catch (err) {
      setError(err instanceof Error ? err.message : "加载风险事实失败");
    } finally {
      setLoadingList(false);
    }
  }, [statusFilter, ruleCode, severityFilter, sourceFilter, search, page, pageSize, initialFactId]);

  const loadDetail = useCallback(async (id: string, signal?: AbortSignal) => {
    setLoadingDetail(true);
    setDetailError(null);
    try {
      const res = await apiFetch<{ fact: FactDetailDTO }>(`/api/v1/facts/${encodeURIComponent(id)}`, { signal });
      if (signal?.aborted) return;
      setDetail(res.fact);
      setNote(res.fact.resolutionNote ?? "");
    } catch (err) {
      if (signal?.aborted) return;
      setDetail(null);
      setDetailError(err instanceof ApiError && err.status === 404
        ? "这条风险事实已不存在，请刷新原视图。"
        : err instanceof Error ? err.message : "加载详情失败");
    } finally {
      if (!signal?.aborted) setLoadingDetail(false);
    }
  }, []);

  useEffect(() => {
    if (initialFactId) return;
    const t = window.setTimeout(() => void loadFacts(), 180);
    return () => window.clearTimeout(t);
  }, [initialFactId, loadFacts]);

  useEffect(() => {
    setSelectedEvidenceId(null);
    setEvidencePage(1);
    if (!selectedId) {
      setDetail(null);
      setDetailError(null);
      setLoadingDetail(false);
      return;
    }
    const controller = new AbortController();
    void loadDetail(selectedId, controller.signal);
    return () => controller.abort();
  }, [selectedId, loadDetail]);

  const handleTriage = async (
    nextStatus: "confirmed" | "false_positive" | "fixed" | "accepted",
    addWhitelist = false
  ) => {
    if (!detail) return;
    setSaving(true);
    setFeedback(null);
    try {
      await apiFetch(`/api/v1/facts/${detail.id}`, {
        method: "PATCH",
        body: JSON.stringify({
          status: nextStatus,
          resolutionNote: note.trim() || null,
          ...(addWhitelist
            ? {
                addWhitelist: true,
                whitelistScope: "endpoint",
                whitelistTtlDays: whitelistTtl === "permanent" ? null : Number(whitelistTtl),
              }
            : {}),
        }),
      });
      setFeedback({
        type: "ok",
        text: addWhitelist
          ? `已标为误报并加入接口级白名单（${whitelistTtl === "permanent" ? "长期有效" : `${whitelistTtl} 天`}，已采集基线防漂移）`
          : `状态已更新为「${STATUS_LABEL[nextStatus]}」`,
      });
      await Promise.all([loadFacts(), loadDetail(detail.id)]);
    } catch (err) {
      setFeedback({ type: "err", text: err instanceof Error ? err.message : "研判提交失败" });
    } finally {
      setSaving(false);
    }
  };

  const firstDataType = detail?.evidences[0]?.matchedDataTypes[0];
  const allEvidences = detail?.evidences ?? [];
  const evidenceTotal = allEvidences.length;
  const evidenceTotalPages = Math.max(1, Math.ceil(evidenceTotal / evidencePageSize));
  const safeEvidencePage = Math.min(Math.max(1, evidencePage), evidenceTotalPages);
  const pagedEvidences = allEvidences.slice(
    (safeEvidencePage - 1) * evidencePageSize,
    safeEvidencePage * evidencePageSize
  );

  return (
    <div className="flex h-full min-h-0 w-full flex-col gap-3.5">
      {initialFactId && onBackToList && (
        <button type="button" onClick={onBackToList}
          className="self-start rounded-lg border border-slate-200 px-3 py-2 text-sm font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:text-slate-200 dark:hover:bg-slate-800"
        >
          返回待处置风险列表
        </button>
      )}
      <div className={initialFactId ? "hidden" : "relative z-10 flex shrink-0 flex-wrap items-center gap-3 rounded-xl border border-slate-200 bg-white p-3.5 shadow-sm dark:border-slate-800 dark:bg-slate-900"}>
        <Input
          size="md"
          type="text"
          value={search}
          onChange={(e) => {
            setSearch(e.target.value);
            setPage(1);
          }}
          placeholder="搜索风险标题、域名、接口路径或规则编号..."
          leftIcon={<Search className="h-4 w-4" />}
          containerClassName="min-w-[220px] flex-1"
        />
        <Select
          size="md"
          ariaLabel="按状态筛选"
          value={statusFilter}
          onChange={(v) => {
            setStatusFilter(v);
            setPage(1);
          }}
          options={STATUS_OPTIONS}
          className="w-[180px]"
        />
        <Select
          size="md"
          ariaLabel="按严重度筛选"
          value={severityFilter}
          onChange={(v) => {
            setSeverityFilter(v);
            setPage(1);
          }}
          options={SEVERITY_FILTER_OPTIONS}
          className="w-[156px]"
        />
        <Select
          size="md"
          ariaLabel="按来源筛选"
          value={sourceFilter}
          onChange={(v) => {
            setSourceFilter(v);
            setPage(1);
          }}
          options={SOURCE_FILTER_OPTIONS}
          className="w-[144px]"
        />
        {ruleCode && (
          <button
            type="button"
            aria-label="清除规则筛选"
            onClick={() => {
              setRuleCode(undefined);
              setPage(1);
            }}
            className="inline-flex min-w-0 max-w-full items-center gap-1.5 rounded-lg border border-slate-200 px-2.5 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:text-slate-200 dark:hover:bg-slate-800"
          >
            <span className="truncate">规则 {ruleCode}</span>
            <X className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
          </button>
        )}
        <button
          type="button"
          onClick={() => void loadFacts()}
          className="inline-flex h-9 items-center gap-1.5 rounded-lg border border-slate-200 bg-white px-3 text-sm font-medium text-slate-700 transition-colors hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-200 dark:hover:bg-slate-800"
        >
          <RefreshCw className={`h-4 w-4 ${loadingList ? "animate-spin" : ""}`} />
          刷新
        </button>
      </div>

      {error && (
        <div className="flex shrink-0 items-center gap-2 rounded-xl border border-rose-300 bg-rose-50 px-4 py-3 text-sm text-rose-800 dark:border-rose-800 dark:bg-rose-950/50 dark:text-rose-200">
          <AlertTriangle className="h-4 w-4 shrink-0" />
          <span>{error}</span>
        </div>
      )}

      <div className="flex min-h-0 flex-1 flex-col gap-4 lg:flex-row">
        <div className={initialFactId ? "hidden" : "flex max-h-[420px] w-full shrink-0 flex-col gap-2 lg:h-full lg:max-h-none lg:min-h-0 lg:w-[380px] xl:w-[420px]"}>
          <div className="flex shrink-0 items-center justify-between px-1 text-xs font-medium text-slate-500 dark:text-slate-400">
            <span className="inline-flex items-center">
              {statusFilter === "active" ? "待处置风险事实" : "聚合风险事实"}
              <TermTooltip termKey="risk_fact" />
              <span className="ml-1">（按优先级</span>
              <TermTooltip termKey="priority_score" />
              <span>排序）</span>
            </span>
            <span>共 {total} 条</span>
          </div>
          {loadingList && facts.length === 0 ? (
            <div className="h-64 animate-pulse rounded-xl border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900" />
          ) : facts.length === 0 ? (
            <div className="rounded-xl border border-dashed border-slate-300 bg-white p-8 text-center text-sm text-slate-500 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-400">
              当前筛选条件下暂无风险事实
            </div>
          ) : (
            <div className="min-h-0 flex-1 space-y-2 overflow-y-auto pr-1">
              {facts.map((item) => {
                const active = item.id === selectedId;
                const reopened = item.status === "reopened" || (item.reopenCount ?? 0) > 0;
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => {
                      setSelectedId(item.id);
                      setFeedback(null);
                    }}
                    className={`w-full rounded-xl border p-3.5 text-left transition ${
                      active
                        ? "border-cyan-500 bg-cyan-50/60 ring-1 ring-cyan-500 dark:border-cyan-500 dark:bg-cyan-950/30"
                        : "border-slate-200 bg-white hover:border-slate-300 dark:border-slate-800 dark:bg-slate-900 dark:hover:border-slate-700"
                    }`}
                  >
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className={`rounded border px-1.5 py-0.5 text-[11px] font-semibold ${SEVERITY_BADGE_CLASS[item.severity] ?? ""}`}>
                        {SEVERITY_LABEL[item.severity] ?? item.severity}
                      </span>
                      <span className={`rounded border px-1.5 py-0.5 text-[11px] font-semibold ${STATUS_BADGE[item.status] ?? ""}`}>
                        {STATUS_LABEL[item.status] ?? item.status}
                      </span>
                      <span
                        className={`inline-flex items-center rounded border px-1.5 py-0.5 text-[11px] font-semibold ${
                          SOURCE_BADGE[item.source] ?? SOURCE_BADGE.passive_traffic
                        }`}
                      >
                        {SOURCE_LABEL[item.source] ?? item.source}
                        {item.source === "both" && (
                          <TermTooltip termKey="dual_confirmed" iconSize={11} />
                        )}
                      </span>
                      {reopened && (
                        <span className="inline-flex items-center gap-1 rounded border border-fuchsia-400 bg-fuchsia-100 px-1.5 py-0.5 text-[11px] font-bold text-fuchsia-800 dark:border-fuchsia-700 dark:bg-fuchsia-950 dark:text-fuchsia-300">
                          <RotateCcw className="h-3 w-3" />
                          复发 ×{item.reopenCount ?? 1}
                        </span>
                      )}
                      <span className="ml-auto font-mono text-xs font-semibold text-slate-600 dark:text-slate-300">
                        P{item.priorityScore}
                      </span>
                    </div>
                    <div className="mt-2 line-clamp-2 text-sm font-semibold text-slate-900 dark:text-slate-100">
                      {item.title}
                    </div>
                    <div className="mt-1.5 truncate font-mono text-xs text-slate-600 dark:text-slate-400">
                      {item.endpoint.method} {item.asset.host}{item.endpoint.normalizedPath}
                    </div>
                    <div className="mt-2 flex flex-wrap items-center gap-3 text-xs text-slate-500 dark:text-slate-400">
                      <span>累计命中 <strong className="text-slate-800 dark:text-slate-200">{item.occurrenceCount}</strong> 次</span>
                      <span>单次最高泄露 <strong className="text-rose-700 dark:text-rose-300">{item.maxAffectedRecords}</strong> 条</span>
                      <span className="ml-auto">{formatRelativeTime(item.lastSeenAt)}</span>
                    </div>
                  </button>
                );
              })}
            </div>
          )}
          <Pagination
            compact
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
            className="shrink-0 rounded-xl border border-slate-200 bg-white px-3 py-2 shadow-sm dark:border-slate-800 dark:bg-slate-900"
          />
        </div>

        <div className="flex min-w-0 flex-1 flex-col lg:h-full lg:min-h-0">
          {!selectedId || (!detail && !loadingDetail) ? (
            <div className="flex min-h-[240px] flex-1 items-center justify-center rounded-xl border border-dashed border-slate-300 bg-white p-10 text-center text-sm text-slate-500 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-400">
              {detailError ?? (initialFactId ? "正在加载所选风险事实…" : "请从左侧选择一条风险事实查看脱敏证据与修复建议")}
            </div>
          ) : loadingDetail && !detail ? (
            <div className="h-96 animate-pulse rounded-xl border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900" />
          ) : detail ? (
            <div className="space-y-4 rounded-xl border border-slate-200 bg-white p-5 shadow-sm lg:h-full lg:min-h-0 lg:overflow-y-auto dark:border-slate-800 dark:bg-slate-900">
              <div className="flex flex-wrap items-start justify-between gap-3 border-b border-slate-200 pb-4 dark:border-slate-800">
                <div className="space-y-1.5">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className={`rounded border px-2 py-0.5 text-xs font-semibold ${SEVERITY_BADGE_CLASS[detail.severity] ?? ""}`}>
                      {SEVERITY_LABEL[detail.severity] ?? detail.severity}
                    </span>
                    <span className={`rounded border px-2 py-0.5 text-xs font-semibold ${STATUS_BADGE[detail.status] ?? ""}`}>
                      {STATUS_LABEL[detail.status] ?? detail.status}
                    </span>
                    <span
                      className={`inline-flex items-center rounded border px-2 py-0.5 text-xs font-semibold ${
                        SOURCE_BADGE[detail.source] ?? SOURCE_BADGE.passive_traffic
                      }`}
                    >
                      {SOURCE_LABEL[detail.source] ?? detail.source}
                      {detail.source === "both" && (
                        <TermTooltip termKey="dual_confirmed" iconSize={12} />
                      )}
                    </span>
                    {(detail.status === "reopened" || (detail.reopenCount ?? 0) > 0) && (
                      <span className="inline-flex items-center gap-1 rounded border border-fuchsia-400 bg-fuchsia-100 px-2 py-0.5 text-xs font-bold text-fuchsia-800 dark:border-fuchsia-700 dark:bg-fuchsia-950 dark:text-fuchsia-300">
                        <RotateCcw className="h-3.5 w-3.5" />
                        复发 ×{detail.reopenCount ?? 1}
                        <TermTooltip termKey="reopened" iconSize={12} />
                      </span>
                    )}
                    {detail.rule.owaspApiTag && (
                      <span className="rounded border border-cyan-300 bg-cyan-50 px-2 py-0.5 text-xs font-medium text-cyan-800 dark:border-cyan-800/80 dark:bg-cyan-950/60 dark:text-cyan-300">
                        {detail.rule.owaspApiTag}
                      </span>
                    )}
                    {detail.rule.inTheWild && (
                      <span className="inline-flex items-center gap-1 rounded border border-rose-300 bg-rose-50 px-2 py-0.5 text-xs font-semibold text-rose-700 dark:border-rose-800 dark:bg-rose-950/70 dark:text-rose-300">
                        <Flame className="h-3.5 w-3.5" />
                        在野高危利用
                      </span>
                    )}
                  </div>
                  <h2 className="text-base font-bold text-slate-900 dark:text-slate-100">{detail.title}</h2>
                  <div className="font-mono text-xs text-slate-600 dark:text-slate-400">
                    {detail.endpoint.method} {detail.asset.host}{detail.endpoint.normalizedPath}
                    {detail.endpoint.observedPort > 0 && ` · 观测端口 ${detail.endpoint.observedPort}`} · 规则 {detail.rule.code}
                  </div>
                </div>
                {onInspectInGraph && (
                  <button
                    type="button"
                    onClick={() =>
                      onInspectInGraph({ assetId: detail.assetId, dataType: firstDataType })
                    }
                    className="inline-flex items-center gap-1.5 rounded-lg border border-cyan-500 bg-cyan-50 px-3 py-1.5 text-xs font-semibold text-cyan-800 hover:bg-cyan-100 dark:border-cyan-700 dark:bg-cyan-950/60 dark:text-cyan-200 dark:hover:bg-cyan-900/60"
                  >
                    <Network className="h-3.5 w-3.5" />
                    直达知识图谱
                  </button>
                )}
              </div>

              <div className="rounded-lg border border-emerald-200 bg-emerald-50/70 p-3.5 text-sm dark:border-emerald-900 dark:bg-emerald-950/30">
                <div className="mb-1 flex items-center gap-1.5 text-xs font-bold text-emerald-800 dark:text-emerald-300">
                  <ShieldCheck className="h-4 w-4" />
                  风险知识库修复建议
                </div>
                <p className="text-slate-800 dark:text-slate-200">{detail.rule.remediation}</p>
              </div>

              <div className="space-y-3 rounded-lg border border-slate-200 bg-slate-50/70 p-3.5 dark:border-slate-800 dark:bg-slate-950/60">
                <div className="text-xs font-semibold text-slate-700 dark:text-slate-300">研判与闭环处置</div>
                <Input
                  size="md"
                  type="text"
                  value={note}
                  onChange={(e) => setNote(e.target.value)}
                  placeholder="填写处置备注或加白原因（可选）..."
                />
                <div className="flex flex-wrap items-center gap-2">
                  <button
                    type="button"
                    disabled={saving}
                    onClick={() => void handleTriage("confirmed")}
                    className="inline-flex items-center gap-1.5 rounded-lg bg-rose-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-rose-700 disabled:opacity-50"
                  >
                    <ShieldAlert className="h-3.5 w-3.5" />
                    确认风险
                  </button>
                  <div className="inline-flex items-center gap-1.5">
                    <Select<WhitelistTtlOption>
                      size="sm"
                      ariaLabel="白名单有效期"
                      value={whitelistTtl}
                      onChange={setWhitelistTtl}
                      options={WHITELIST_TTL_OPTIONS}
                      disabled={saving}
                      className="w-[116px]"
                    />
                    <button
                      type="button"
                      disabled={saving}
                      onClick={() => void handleTriage("false_positive", true)}
                      className="inline-flex h-8 items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 text-xs font-semibold text-slate-800 hover:bg-slate-100 disabled:opacity-50 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200 dark:hover:bg-slate-800"
                    >
                      <ShieldOff className="h-3.5 w-3.5" />
                      误报并加白
                    </button>
                  </div>
                  <button
                    type="button"
                    disabled={saving}
                    onClick={() => void handleTriage("fixed")}
                    className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-emerald-700 disabled:opacity-50"
                  >
                    <CheckCircle2 className="h-3.5 w-3.5" />
                    标记已修复
                  </button>
                  <button
                    type="button"
                    disabled={saving}
                    onClick={() => void handleTriage("accepted")}
                    className="rounded-lg border border-amber-400 bg-amber-50 px-3 py-1.5 text-xs font-semibold text-amber-800 hover:bg-amber-100 disabled:opacity-50 dark:border-amber-700 dark:bg-amber-950/60 dark:text-amber-300"
                  >
                    风险接受
                  </button>
                  <button
                    type="button"
                    disabled
                    title="V2 规划能力：支持在授权白名单与只读约束下调用 ARTEX / 重放引擎进行低频受控验证"
                    className="ml-auto inline-flex cursor-not-allowed items-center gap-1.5 rounded-lg border border-dashed border-slate-300 bg-slate-100 px-3 py-1.5 text-xs font-medium text-slate-400 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-500"
                  >
                    <Sparkles className="h-3.5 w-3.5" />
                    受控只读复测（V2 · 预留 ARTEX/重放验证）
                  </button>
                </div>
                {feedback && (
                  <div
                    className={`text-xs font-medium ${
                      feedback.type === "ok"
                        ? "text-emerald-700 dark:text-emerald-400"
                        : "text-rose-700 dark:text-rose-400"
                    }`}
                  >
                    {feedback.text}
                  </div>
                )}
              </div>

              <div className="space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2 text-xs font-semibold text-slate-700 dark:text-slate-300">
                  <span className="inline-flex items-center">
                    证据时间线（最近 {detail.evidences.length} 条）
                    <TermTooltip termKey="masked_evidence" />
                  </span>
                  <span className="inline-flex items-center text-slate-500 dark:text-slate-400">
                    默认全量强脱敏 · 临时明文仅内存暂存不落库
                    <TermTooltip termKey="ephemeral_plaintext" />
                  </span>
                </div>
                {detail.evidences.length === 0 ? (
                  <div className="rounded-lg border border-dashed border-slate-300 p-6 text-center text-xs text-slate-500 dark:border-slate-700 dark:text-slate-400">
                    暂无脱敏证据样本
                  </div>
                ) : (
                  <div className="divide-y divide-slate-200 overflow-hidden rounded-lg border border-slate-200 bg-white dark:divide-slate-800 dark:border-slate-800 dark:bg-slate-950/60">
                    {pagedEvidences.map((ev) => {
                      const isSelected = selectedEvidenceId === ev.id;
                      return (
                        <div
                          key={ev.id}
                          role="button"
                          tabIndex={0}
                          onClick={() => setSelectedEvidenceId(ev.id)}
                          onKeyDown={(e) => {
                            if (e.key === "Enter" || e.key === " ") {
                              e.preventDefault();
                              setSelectedEvidenceId(ev.id);
                            }
                          }}
                          className={`flex cursor-pointer flex-wrap items-center justify-between gap-3 px-3 py-2.5 text-xs transition-colors ${
                            isSelected
                              ? "bg-cyan-50/80 dark:bg-cyan-950/40"
                              : "hover:bg-slate-50 dark:hover:bg-slate-900/70"
                          }`}
                        >
                          <div className="flex min-w-0 flex-1 flex-wrap items-center gap-2 text-slate-600 dark:text-slate-300">
                            <span className="inline-flex shrink-0 items-center gap-1 font-medium text-slate-900 dark:text-slate-100">
                              <Clock className="h-3.5 w-3.5 text-cyan-600 dark:text-cyan-400" />
                              {formatDateTime(ev.occurredAt)}
                            </span>
                            <span className="shrink-0 rounded bg-slate-200 px-1.5 py-0.5 font-mono text-[11px] text-slate-800 dark:bg-slate-800 dark:text-slate-200">
                              HTTP {ev.httpStatus}
                            </span>
                            <span className="shrink-0 text-slate-600 dark:text-slate-300">
                              {AUTH_TYPE_LABEL[ev.authType] ?? ev.authType}
                            </span>
                            {ev.sourceIp && (
                              <span className="shrink-0 font-mono text-[11px] text-slate-500 dark:text-slate-400">
                                {ev.sourceIp}
                              </span>
                            )}
                            {ev.actorHash && (
                              <span className="shrink-0 font-mono text-[11px] text-slate-500 dark:text-slate-400">
                                Actor:{ev.actorHash.slice(0, 10)}
                              </span>
                            )}
                            <div className="flex flex-wrap items-center gap-1">
                              {ev.matchedDataTypes.map((dt) => (
                                <span
                                  key={dt}
                                  className="rounded border border-rose-300 bg-rose-100 px-1.5 py-0.5 text-[11px] font-semibold text-rose-800 dark:border-rose-800 dark:bg-rose-950/70 dark:text-rose-300"
                                >
                                  {getDataTypeLabel(dt)}
                                </span>
                              ))}
                              <span className="rounded bg-slate-100 px-1.5 py-0.5 font-medium text-slate-700 dark:bg-slate-800/80 dark:text-slate-300">
                                命中 {ev.matchedCount} 条
                              </span>
                            </div>
                            {ev.hasEphemeralPlaintext && (
                              <span className="inline-flex shrink-0 items-center gap-1 rounded border border-amber-300/80 bg-amber-50 px-1.5 py-0.5 text-[11px] font-medium text-amber-800 dark:border-amber-800/80 dark:bg-amber-950/50 dark:text-amber-300">
                                <Eye className="h-3 w-3" />
                                可查临时明文
                              </span>
                            )}
                          </div>

                          <button
                            type="button"
                            onClick={(e) => {
                              e.stopPropagation();
                              setSelectedEvidenceId(ev.id);
                            }}
                            className={`shrink-0 rounded-md border px-2.5 py-1 text-[11px] font-semibold transition-colors ${
                              isSelected
                                ? "border-cyan-600 bg-cyan-600 text-white hover:bg-cyan-500 dark:border-cyan-600 dark:bg-cyan-600 dark:text-white dark:hover:bg-cyan-500"
                                : "border-slate-300 bg-white text-slate-700 hover:border-cyan-400 hover:text-cyan-700 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200 dark:hover:border-cyan-600 dark:hover:text-cyan-300"
                            }`}
                          >
                            {isSelected ? "当前详情" : "查看详情"}
                          </button>
                        </div>
                      );
                    })}
                  </div>
                )}
                <Pagination
                  compact
                  page={safeEvidencePage}
                  pageSize={evidencePageSize}
                  total={evidenceTotal}
                  totalPages={evidenceTotalPages}
                  pageSizeOptions={[8, 16, 32]}
                  onPageChange={setEvidencePage}
                  onPageSizeChange={(n) => {
                    setEvidencePageSize(n);
                    setEvidencePage(1);
                  }}
                />
              </div>
            </div>
          ) : null}
        </div>
      </div>

      {detail && (
        <EvidenceDetailDrawer
          factId={detail.id}
          evidences={detail.evidences}
          selectedEvidenceId={selectedEvidenceId}
          onSelectEvidence={setSelectedEvidenceId}
          onClose={() => setSelectedEvidenceId(null)}
        />
      )}
    </div>
  );
}
