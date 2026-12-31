"use client";

import {RequestPath} from "./RequestPath";
import {SourceBlock} from "./SourceBlock";
import React, { useCallback, useEffect, useRef, useState } from "react";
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
  ShieldCheck,
  ShieldOff,
  X,
} from "lucide-react";
import { RiskStatistics } from "./RiskStatistics";
import { externalName, UTF8_WATCH } from "@/lib/external-guidance";
import { AlertExplanation } from "./ExternalAlertsPanel";
import { stages } from "@/lib/incident-workflow";
import type { OverviewTabProps } from "./OverviewTab";
import { EndpointPackets } from "./EndpointPackets";
import { missingLabels } from "@/lib/packet-state";
import { FactKnowledge } from "./KnowledgePanel";
import type { KnowledgeBinding } from "@/lib/knowledge";
import { FactVerification } from "./FactVerification";
import type { Verification, VerificationInput } from "@/lib/fact-verification";
import { apiDocsPath } from "@/lib/websec";
import type { FactPort } from "@/lib/fact-groups";
import { categoryLabels, factCategory, type FactCategory, type CategoryCounts, WEAK_RULE, KEY_LABEL, HEADER_RULE, QUERY_RULE, AUTH_REVIEW, AUTH_GUIDANCE, evidenceAuthHint, historicalNumberLabel, CONFIDENCE, evidenceReview, type RiskReview } from "@/lib/risk-review";
import { BulkEvidence } from "./BulkEvidence";
import { BehaviorDetail } from "@/components/BehaviorTab";
import { EvidenceDetailDrawer } from "@/components/EvidenceDetailDrawer";
import { Input } from "@/components/ui/Input";
import { Pagination, PageViewport } from "@/components/ui/Pagination";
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
  onIncident?:(id:string)=>void;
  onNavigateTab?: OverviewTabProps["onNavigateTab"];
  initialConfirmed?: boolean;
  attemptsOnly?: boolean;
  initialFactId?: string;
  externalAlertId?:string;
  initialRuleCode?: string;
  focusFromGraph?: boolean;
  onInspectInGraph?: (context: { factId:string; assetId?: string; dataType?: string }) => void;
}

interface FactItem extends FactListItemDTO {
  review?: RiskReview;
  ports?: FactPort[];
  reopenCount?: number;
  assignee?: string | null;
  resolutionNote?: string | null;
}

type EvidenceItem = FactEvidenceDTO;

interface FactDetailDTO extends FactItem {
  incidents?:{id:string;stage:string;businessName:string}[];
  rule: FactItem["rule"] & {
    description: string;
    remediation: string;
  };
  disputedEvidence?:string[];
  reviewFields?:{id:string;reviewRevision:number;direction:string;dataType:string;jsonPath:string}[];
  evidences: EvidenceItem[];
  knowledge?:KnowledgeBinding|null;
  verifications?: Verification[];
}

function riskTitle(fact:FactItem, evidence?:Pick<FactEvidenceDTO,"matchedDataTypes"> | null) {
  if (fact.ports?.[0].documentPath) return fact.status==="confirmed" ? "API 文档暴露" : "API 文档访问范围";
  const external=fact.source==="external"&&externalName(fact.rule.name);
  if(external&&fact.title.startsWith(fact.rule.name))return external.title+" · "+fact.title;
  const types=evidence?.matchedDataTypes;
  const route=" ("+fact.endpoint.method+" "+fact.endpoint.normalizedPath+")";
  if (fact.rule.code==="SENSITIVE_DEBUG_PATH_EXPOSED" && fact.status==="confirmed" && apiDocsPath(fact.endpoint.normalizedPath)==="docs")
    return "API 文档暴露"+route;
  if (fact.rule.code==="STACK_TRACE_LEAK" && ["open","reopened"].includes(fact.status))
    return "疑似异常堆栈或调试信息泄露"+route;
  if (fact.status!=="confirmed" && fact.rule.code==="SECRET_KEY_RESPONSE_LEAK" && fact.review?.keyEvidence) {
    return KEY_LABEL[fact.review.keyEvidence]+route;
  }
  if (fact.status!=="confirmed" && fact.rule.code==="SECRET_KEY_RESPONSE_LEAK" && types?.includes("private_key")) {
    return "疑似私钥片段，待核实"+route;
  }
  if (fact.rule.code===QUERY_RULE && fact.severity==="low" && types?.length===1 && types[0]==="jwt") return "URL 查询参数含 JWT 格式值"+route;
  return fact.title;
}

const RESPONSE_LABELS: Record<string,string> = {
  SHADOW_API_SENSITIVE_FLOW:"影子接口治理", SECRET_KEY_RESPONSE_LEAK:"响应凭证",
  UNAUTH_SENSITIVE_PLAINTEXT:"鉴权待核实", BULK_SENSITIVE_EXPORT:"批量敏感响应",
  EXCESSIVE_PII_EXPOSURE:"多类个人信息",
};

const kinds:FactCategory[]=["vulnerabilities","confirmed","potential","data","hardening","attack"];
function kindLabel(fact:FactItem) {
  if(fact.rule.code===UTF8_WATCH && fact.status==="observing")return "编码观察";
  return categoryLabels[factCategory(fact.status,fact.rule.code)];
}

const STATUS_OPTIONS: SelectOption<string>[] = [
  { value: "active", label: "待处置" },
  { value: "", label: "全部有效" },
  { value: "open", label: "待处理 (open)" },
  { value: "confirmed", label: "已确认 (confirmed)" },
  { value: "reopened", label: "已重开 (reopened)" },
  { value: "observing", label: "观察中 (observing)" },
  { value: "fixed", label: "已修复 (fixed)" },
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
  { value: "external", label: "第三方告警" },
  { value: "active_probe", label: "主动自查" },
  { value: "both", label: "双重实锤" },
];

const SOURCE_LABEL: Record<string, string> = {
  passive_traffic: "被动流量",
  active_probe: "主动自查",
  external: "第三方告警",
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
  open: "待处理",
  reopened: "已重开",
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
  onIncident,
  onNavigateTab,
  initialFactId,
  externalAlertId,
  initialConfirmed,
  attemptsOnly=false,
  initialRuleCode,

  onInspectInGraph,
}: FactsTabProps) {
  const pendingAlert=useRef(externalAlertId);
  const initialFocusFactId = initialFactId ?? null;
  const [facts, setFacts] = useState<FactItem[]>([]);
  const [focusFactId, setFocusFactId] = useState<string | null>(initialFocusFactId);
  const [selectedId, setSelectedId] = useState<string | null>(
    initialFocusFactId ? null : (initialFactId ?? null)
  );
  const [loadedDetail, setDetail] = useState<FactDetailDTO | null>(null);
  const detail = loadedDetail?.id === selectedId ? loadedDetail : null;
  const guide=detail?.source==="external"&&externalName(detail.rule.name,detail.rule.code);
  const [detailError, setDetailError] = useState<string | null>(null);
  const [kind,setKind]=useState<FactCategory|"">(attemptsOnly?"attack":initialConfirmed?"confirmed":initialRuleCode?"":"vulnerabilities");
  const [counts,setCounts]=useState<CategoryCounts>();
  const listRequest=useRef(0);
  const [statusFilter, setStatusFilter] = useState(initialRuleCode || initialConfirmed ? "" : "active");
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
  const [fieldId,setFieldId]=useState("");
  const [note, setNote] = useState("");
  const [whitelistTtl, setWhitelistTtl] = useState<WhitelistTtlOption>("30");
  const [error, setError] = useState<string | null>(null);
  const [feedback, setFeedback] = useState<{ type: "ok" | "err"; text: string } | null>(null);
  const [compareFact,setCompareFact]=useState("");
  const [selectedEvidenceId, setSelectedEvidenceId] = useState<string | null>(null);
  const validDetailIdRef = useRef<string | null>(null);
  const clearedFocusRef = useRef(false);

  const loadFacts = useCallback(
    async (overrides?: {
      focusFactId?: string | null;
      statusFilter?: string;
      page?: number;
    }) => {
      const request=++listRequest.current;
      const effectiveFocusFactId =
        overrides && "focusFactId" in overrides ? (overrides.focusFactId ?? null) : focusFactId;
      const effectiveStatus =
        overrides && "statusFilter" in overrides
          ? (overrides.statusFilter ?? "")
          : statusFilter;
      const effectivePage = overrides?.page ?? page;

      setLoadingList(true);
      setError(null);
      try {
        const qs = new URLSearchParams();
        qs.set("page", String(effectivePage));
        qs.set("pageSize", String(pageSize));
        if (effectiveFocusFactId) {
          qs.set("factId", effectiveFocusFactId);
        } else {
          qs.set("groupBy","interface");
          if (!attemptsOnly) qs.set("categories","1");
          if (kind) qs.set("kind",kind);
          if (effectiveStatus) qs.set("status", effectiveStatus);
          if (ruleCode) qs.set("ruleCode", ruleCode);
          if (severityFilter) qs.set("severity", severityFilter);
          if (sourceFilter) qs.set("source", sourceFilter);
          if (search.trim()) qs.set("search", search.trim());
        }
        const res = await apiFetch<{
          facts: FactItem[];
          counts?: CategoryCounts;
          total: number;
          page?: number;
          pageSize?: number;
          totalPages?: number;
          pagination?: PaginationMeta;
        }>(`/api/v1/facts?${qs.toString()}`);
        if (request!==listRequest.current) return;
        setCounts(res.counts);
        setFacts(res.facts);
        const nextTotal = res.pagination?.total ?? res.total ?? res.facts.length;
        const nextTotalPages =
          res.pagination?.totalPages ??
          res.totalPages ??
          Math.max(1, Math.ceil(nextTotal / pageSize));
        setTotal(nextTotal);
        setTotalPages(nextTotalPages);
        if (effectivePage > nextTotalPages) {
          setPage(nextTotalPages);
        }
        setSelectedId((prev) => {
          if (effectiveFocusFactId) {
            return res.facts.some((f) => f.id === effectiveFocusFactId)
              ? effectiveFocusFactId
              : null;
          }
          if (prev && res.facts.some((f) => f.id === prev || f.ports?.some(p=>p.id===prev))) return prev;
          if (prev && validDetailIdRef.current === prev) return prev;
          if (
            initialFactId &&
            !clearedFocusRef.current &&
            res.facts.some((f) => f.id === initialFactId || f.ports?.some(p=>p.id===initialFactId))
          ) {
            return initialFactId;
          }
          return null;
        });
      } catch (err) {
        if (request===listRequest.current) setError(err instanceof Error ? err.message : "加载风险事实失败");
      } finally {
        if (request===listRequest.current) setLoadingList(false);
      }
    },
    [
      focusFactId,
      attemptsOnly,
      kind,
      statusFilter,
      ruleCode,
      severityFilter,
      sourceFilter,
      search,
      page,
      pageSize,
      initialFactId,
    ]
  );

  const clearGraphFocus = useCallback(() => {
    clearedFocusRef.current = true;
    setFocusFactId(null);
    setKind(attemptsOnly?"attack":"vulnerabilities");
    setSelectedId(null);
    setStatusFilter("active");
    setSeverityFilter("");
    setSourceFilter("");
    setSearch("");
    setRuleCode(undefined);
    setPage(1);
    setFeedback(null);
  }, [attemptsOnly]);

  const loadDetail = useCallback(async (id: string, signal?: AbortSignal, evPage = 1, evSize = 8) => {
    setLoadingDetail(true);
    setDetailError(null);
    try {
      const qs = new URLSearchParams({
        masked: "1",
        evidencePage: String(evPage),
        evidencePageSize: String(evSize),
      });
      const res = await apiFetch<{ fact: FactDetailDTO & { evidencePagination?: PaginationMeta } }>(
        `/api/v1/facts/${encodeURIComponent(id)}?${qs.toString()}`,
        { signal }
      );
      if (signal?.aborted) return;
      validDetailIdRef.current = res.fact.id;
      setDetail(res.fact);
      if(pendingAlert.current){
        const hit=res.fact.evidences.find(ev=>ev.external?.alertId===pendingAlert.current);
        pendingAlert.current=undefined;
        if(hit)setSelectedEvidenceId(hit.id);
        else setFeedback({type:"err",text:"该条告警的证据已不在当前时间线中。"});
      }
      setFieldId("");
      setNote(res.fact.resolutionNote ?? "");
    } catch (err) {
      if (signal?.aborted) return;
      validDetailIdRef.current = null;
      setDetail(null);
      setDetailError(
        err instanceof ApiError && err.status === 404
          ? "这条风险事实已被排除或不存在，请刷新原视图。"
          : err instanceof Error
            ? err.message
            : "加载详情失败"
      );
    } finally {
      if (!signal?.aborted) setLoadingDetail(false);
    }
  }, []);

  const handleEvidenceShredded = useCallback((evidenceId: string) => {
    setDetail((prev) => {
      if (!prev) return prev;
      return {
        ...prev,
        evidences: prev.evidences.map((ev) =>
          ev.id === evidenceId
            ? {
                ...ev,
                unavailable: "removed",
                hasEphemeralPlaintext: false,
                businessAvailable: false,
                packetAvailable: false,
                ephemeralAvailable: false,
                ephemeralExpiresAt: null,
                rawStorageMode: "none",
                rawPacket: null,
              }
            : ev
        ),
      };
    });
    const currentFactId = validDetailIdRef.current;
    if (!currentFactId) return;
    void apiFetch<{ fact: FactDetailDTO & { evidencePagination?: PaginationMeta } }>(
      `/api/v1/facts/${encodeURIComponent(currentFactId)}?masked=1&evidencePage=${evidencePage}&evidencePageSize=${evidencePageSize}`
    )
      .then((res) => {
        if (validDetailIdRef.current === currentFactId) {
          setDetail(res.fact);
      setFieldId("");
        }
      })
      .catch(() => {
        // Optimistic update already reflected locally
      });
  }, [evidencePage, evidencePageSize]);

  useEffect(() => {
    const t = window.setTimeout(() => void loadFacts(), search.trim() ? 180 : 0);
    return () => window.clearTimeout(t);
  }, [loadFacts, search]);

  useEffect(() => {
    setSelectedEvidenceId(null);
    setEvidencePage(1);
  }, [selectedId]);

  useEffect(() => {
    if (!selectedId) {
      validDetailIdRef.current = null;
      setDetail(null);
      setDetailError(null);
      setLoadingDetail(false);
      return;
    }
    const controller = new AbortController();
    void loadDetail(selectedId, controller.signal, evidencePage, evidencePageSize);
    return () => controller.abort();
  }, [selectedId, evidencePage, evidencePageSize, loadDetail]);

  const handleTriage = async (
    nextStatus: "confirmed" | "false_positive" | "fixed" | "accepted",
    addWhitelist = false,
    verification?: VerificationInput,
    assignee?: string,
  ) => {
    if (!detail) return;
    const targetId = detail.id;
    setSaving(true);
    setFeedback(null);
    try {
      await apiFetch(`/api/v1/facts/${targetId}`, {
        method: "PATCH",
        body: JSON.stringify({
          status: nextStatus,
          ...(nextStatus==="false_positive" && !addWhitelist && {legalAccess:true}),
          resolutionNote: note.trim() || null,
          ...(verification && {verification,assignee:assignee || null}),
          ...(addWhitelist
            ? {
                addWhitelist: true,
                whitelistScope: "endpoint",
                whitelistTtlDays: whitelistTtl === "permanent" ? null : Number(whitelistTtl),
              }
            : {}),
        }),
      });

      if (validDetailIdRef.current !== targetId) { await loadFacts(); return; }
      if (nextStatus === "false_positive") {
        validDetailIdRef.current = null;
        setDetail(null);
        setSelectedEvidenceId(null);
        setSelectedId(null);
        setFacts((prev) => prev.filter((item) => item.id !== targetId));
        setTotal((prev) => Math.max(0, prev - 1));
        const clearingFocus = focusFactId === targetId;
        if (clearingFocus) {
          clearedFocusRef.current = true;
          setFocusFactId(null);
          setStatusFilter("active");
          setPage(1);
        }
        setFeedback({
          type: "ok",
          text: "已标记误报，审计证据已保留。系统每分钟核对关联事件。",
        });
        await loadFacts(
          clearingFocus
            ? { focusFactId: null, statusFilter: "active", page: 1 }
            : undefined
        );
      } else {
        setFeedback({
          type: "ok",
          text: verification?.step==="failed" ? "已登记复核未通过，继续整改" : `状态已更新为「${STATUS_LABEL[nextStatus]}」`+(["fixed","accepted"].includes(nextStatus)?"，系统每分钟核对关联事件。":""),
        });
        await Promise.all([loadFacts(), loadDetail(targetId, undefined, evidencePage, evidencePageSize)]);
      }
    } catch (err) {
      setFeedback({ type: "err", text: err instanceof Error ? err.message : "研判提交失败" });
    } finally {
      setSaving(false);
    }
  };

  const ports = facts.find(f=>f.ports?.some(p=>p.id===selectedId))?.ports;
  const firstDataType = detail?.evidences[0]?.matchedDataTypes[0];
  const pagedEvidences = detail?.evidences ?? [];
  const evMeta = (detail as (FactDetailDTO & { evidencePagination?: PaginationMeta }) | null)?.evidencePagination;
  const evidenceTotal = evMeta?.total ?? pagedEvidences.length;
  const evidenceTotalPages = evMeta?.totalPages ?? Math.max(1, Math.ceil(evidenceTotal / evidencePageSize));
  const safeEvidencePage = evMeta?.page ?? Math.min(Math.max(1, evidencePage), evidenceTotalPages);

  return (
    <div className="flex h-full min-h-0 w-full flex-col gap-3.5">
      {!focusFactId && !attemptsOnly && (
        <div role="group" aria-label="按风险分类筛选" className="flex shrink-0 gap-1 overflow-x-auto rounded-xl border border-slate-200 bg-white p-1.5 dark:border-slate-800 dark:bg-slate-900">
          {kinds.map(value=><button type="button" key={value} aria-pressed={kind===value}
            onClick={()=>{
              if (kind===value) return;
              clearedFocusRef.current=true;
              listRequest.current++;
              setSelectedId(null);
              setFacts([]);
              setPage(1);
              setKind(value);
              if (statusFilter==="confirmed" || value==="confirmed") setStatusFilter("active");
            }}
            className="inline-flex min-h-10 shrink-0 grow items-center justify-center gap-2 whitespace-nowrap rounded-lg px-3 text-sm font-medium text-slate-600 hover:bg-slate-100 aria-pressed:bg-cyan-700 aria-pressed:text-white dark:text-slate-300 dark:hover:bg-slate-800 dark:aria-pressed:bg-cyan-400 dark:aria-pressed:text-slate-950">
            {categoryLabels[value]}<span className="rounded-md bg-current/10 px-1.5 text-xs font-semibold tabular-nums">{counts?.[value]??"—"}</span>
          </button>)}
        </div>
      )}
      {kind==="attack" && !focusFactId && <div className="flex shrink-0 flex-wrap items-center justify-between gap-2 text-xs text-slate-600 dark:text-slate-300">
        <span>按接口和规则汇总，包含观察中的尝试。命中请求特征不能证明攻击成功。</span>
        {onNavigateTab && !attemptsOnly && <button className="font-medium text-cyan-700 hover:underline dark:text-cyan-300"
          onClick={()=>onNavigateTab("attack-attempts")}>
          查看攻击记录与尝试 ↗
        </button>}
      </div>}
      <div className="relative z-10 flex shrink-0 flex-wrap items-center gap-3 rounded-xl border border-slate-200 bg-white p-3.5 shadow-sm dark:border-slate-800 dark:bg-slate-900">
        <Input
          size="md"
          type="text"
          value={search}
          onChange={(e) => {
            if (focusFactId) {
              clearedFocusRef.current = true;
              setFocusFactId(null);
            }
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
            if (focusFactId) {
              clearedFocusRef.current = true;
              setFocusFactId(null);
            }
            setSelectedId(null);
            if (!attemptsOnly && v==="confirmed") setKind("confirmed");
            else if (kind==="confirmed" && v && v!=="active") setKind("vulnerabilities");
            setStatusFilter(v);
            setPage(1);
          }}
          options={attemptsOnly || kind==="attack"
            ? STATUS_OPTIONS.filter(o=>o.value!=="confirmed").map(o=>o.value==="active"?{...o,label:"当前尝试（含观察）"}:o)
            : STATUS_OPTIONS}
          className="w-[180px]"
        />
        <Select
          size="md"
          ariaLabel="按严重度筛选"
          value={severityFilter}
          onChange={(v) => {
            if (focusFactId) {
              clearedFocusRef.current = true;
              setFocusFactId(null);
            }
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
            if (focusFactId) {
              clearedFocusRef.current = true;
              setFocusFactId(null);
            }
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
        {onNavigateTab&&<button type="button" onClick={()=>onNavigateTab("external-alerts")}
          className="inline-flex h-9 items-center gap-1.5 rounded-lg border border-slate-200 px-3 text-sm font-medium hover:border-cyan-500 dark:border-slate-700">
          第三方告警 ↗
        </button>}
        <RiskStatistics onNavigateTab={onNavigateTab}/>
        <button
          type="button"
          onClick={() => void loadFacts()}
          className="inline-flex h-9 items-center gap-1.5 rounded-lg border border-slate-200 bg-white px-3 text-sm font-medium text-slate-700 transition-colors hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-200 dark:hover:bg-slate-800"
        >
          <RefreshCw className={`h-4 w-4 ${loadingList ? "animate-spin" : ""}`} />
          刷新
        </button>
      </div>

      {focusFactId && (
        <div className="flex shrink-0 flex-wrap items-center justify-between gap-2.5 rounded-xl border border-cyan-300 bg-cyan-50/90 px-4 py-2.5 text-xs text-cyan-900 shadow-sm dark:border-cyan-800 dark:bg-cyan-950/50 dark:text-cyan-100">
          <div className="flex items-center gap-2 font-medium">
            <Network className="h-4 w-4 shrink-0 text-cyan-600 dark:text-cyan-400" />
            <span>已定位到关联的风险事实</span>
          </div>
          <button
            type="button"
            onClick={clearGraphFocus}
            className="inline-flex items-center gap-1.5 rounded-lg border border-cyan-500/70 bg-white px-2.5 py-1 text-xs font-semibold text-cyan-800 transition-colors hover:bg-cyan-100 dark:border-cyan-700 dark:bg-cyan-950/80 dark:text-cyan-200 dark:hover:bg-cyan-900/70"
          >
            <X className="h-3.5 w-3.5" />
            清除定位，查看待处置风险
          </button>
        </div>
      )}

      {feedback && (
        <div
          className={`flex shrink-0 items-center justify-between gap-2 rounded-xl border px-4 py-2.5 text-xs font-medium ${
            feedback.type === "ok"
              ? "border-emerald-300 bg-emerald-50 text-emerald-800 dark:border-emerald-800 dark:bg-emerald-950/50 dark:text-emerald-200"
              : "border-rose-300 bg-rose-50 text-rose-800 dark:border-rose-800 dark:bg-rose-950/50 dark:text-rose-200"
          }`}
        >
          <span className="inline-flex items-center gap-2">
            {feedback.type === "ok" ? (
              <CheckCircle2 className="h-4 w-4 shrink-0" />
            ) : (
              <AlertTriangle className="h-4 w-4 shrink-0" />
            )}
            <span>{feedback.text}</span>
          </span>
          <button
            type="button"
            aria-label="关闭提示"
            onClick={() => setFeedback(null)}
            className="rounded p-0.5 opacity-70 hover:opacity-100"
          >
            <X className="h-3.5 w-3.5" />
          </button>
        </div>
      )}

      {error && (
        <div className="flex shrink-0 items-center gap-2 rounded-xl border border-rose-300 bg-rose-50 px-4 py-3 text-sm text-rose-800 dark:border-rose-800 dark:bg-rose-950/50 dark:text-rose-200">
          <AlertTriangle className="h-4 w-4 shrink-0" />
          <span>{error}</span>
        </div>
      )}

      <div className="flex min-h-0 flex-1 flex-col gap-4 lg:flex-row">
        <div className="risk-list">
          <div className="flex shrink-0 items-center justify-between px-1 text-xs font-medium text-slate-500 dark:text-slate-400">
            <span className="inline-flex items-center">
              {focusFactId
                ? "关联风险事实"
                : kind==="attack" ? "攻击尝试" : kind==="vulnerabilities" && statusFilter==="active"
                  ? "待研判漏洞" : kind ? categoryLabels[kind] : "规则命中记录"}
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
            focusFactId ? (
              <div className="space-y-3 rounded-xl border border-dashed border-cyan-300 bg-white p-6 text-center text-sm text-slate-600 dark:border-cyan-800/80 dark:bg-slate-900 dark:text-slate-300">
                <p className="font-medium text-slate-800 dark:text-slate-100">
                  该风险记录已被排除或不存在
                </p>
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  该记录可能已被标记为误报、属于已排除资产或无有效审计证据。
                </p>
                <button
                  type="button"
                  onClick={clearGraphFocus}
                  className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-600 px-3 py-1.5 text-xs font-semibold text-white transition-colors hover:bg-cyan-500 dark:bg-cyan-600 dark:hover:bg-cyan-500"
                >
                  清除定位，查看待处置风险
                </button>
              </div>
            ) : (
              <div className="rounded-xl border border-dashed border-slate-300 bg-white p-8 text-center text-sm text-slate-500 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-400">
                当前筛选条件下暂无风险事实
              </div>
            )
          ) : (
            <div key={page+"-"+pageSize} className="risk-list-scroll">
              {facts.map((item) => {
                const active = item.id === selectedId || !!item.ports?.some(p=>p.id===selectedId);
                const reopened = item.status === "reopened" || (item.reopenCount ?? 0) > 0;
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => {
                      setSelectedId(item.id);
                      setFeedback(null);
                    }}
                    aria-pressed={active}
                    className="risk-list-item"
                  >
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className={`rounded border px-1.5 py-0.5 text-[11px] font-semibold ${SEVERITY_BADGE_CLASS[item.severity] ?? ""}`}>
                        {SEVERITY_LABEL[item.severity] ?? item.severity}
                      </span>
                      <span className={`rounded border px-1.5 py-0.5 text-[11px] font-semibold ${STATUS_BADGE[item.status] ?? ""}`}>
                        {STATUS_LABEL[item.status] ?? item.status}
                      </span>
                      <span className="text-xs text-slate-500 dark:text-slate-400">{kindLabel(item)}</span>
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
                      {item.review && (
                        <span title={item.review.reason} className="text-xs font-medium text-slate-600 dark:text-slate-300">
                          {CONFIDENCE[item.review.confidence]}
                          {item.review.relatedRules?.length ? ` · 关联 ${item.review.relatedRules.length} 项` : ""}
                        </span>
                      )}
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
                      {riskTitle(item,item.latestEvidence)}
                    </div>
                    <div className="mt-1.5 truncate font-mono text-xs text-slate-600 dark:text-slate-400">
                      {item.endpoint.method} {item.asset.host}{item.endpoint.normalizedPath}
                    </div>
                    <div className="mt-2 flex flex-wrap items-center gap-3 text-xs text-slate-500 dark:text-slate-400">
                      {item.ports && <span className="font-medium text-cyan-700 dark:text-cyan-300">{item.ports.length} {item.ports[0].documentPath ? "个文档入口" : "条端口记录"}</span>}
                      <span>累计命中 <strong className="text-slate-800 dark:text-slate-200">{item.ports?.reduce((sum,p)=>sum+p.hits,0) ?? item.occurrenceCount}</strong> 次</span>
                      {item.rule.code.startsWith("BEHAVIOR_") ? (
                        <span>触发时最高 {item.maxAffectedRecords} {["BEHAVIOR_DISTINCT","BEHAVIOR_PAGED"].includes(item.rule.code) ? "个高敏值" : "次"}</span>
                      ) : item.rule.code === "PATH_TRAVERSAL_OR_LFI" && item.maxAffectedRecords === 0 ? (
                        <span>已证实影响</span>
                      ) : (
                        <span>单次最高命中 <strong className="text-rose-700 dark:text-rose-300">{item.maxAffectedRecords}</strong> 条</span>
                      )}
                      <span className="ml-auto">{formatRelativeTime(item.lastSeenAt)}</span>
                    </div>
                  </button>
                );
              })}
            </div>
          )}
          <Pagination label="风险事实分页"
            compact
            page={page}
            pageSize={pageSize}
            total={total}
            totalPages={totalPages}
            onPageChange={setPage}
            onPageSizeChange={(n) => {
              setPageSize(n);
              setPage(1);
            }}
            className="rounded-xl border bg-white px-3 dark:bg-slate-900"
          />
        </div>

        <div className="flex min-w-0 flex-1 flex-col lg:h-full lg:min-h-0">
          {focusFactId && !loadingList && facts.length === 0 ? (
            <div className="flex min-h-[240px] flex-1 flex-col items-center justify-center gap-3 rounded-xl border border-dashed border-cyan-300 bg-white p-10 text-center text-sm text-slate-500 dark:border-cyan-800/80 dark:bg-slate-900 dark:text-slate-400">
              <p className="font-medium text-slate-800 dark:text-slate-100">
                该风险记录已被排除或不存在
              </p>
              <button
                type="button"
                onClick={clearGraphFocus}
                className="inline-flex items-center gap-1.5 rounded-lg border border-cyan-500 bg-cyan-50 px-3 py-1.5 text-xs font-semibold text-cyan-800 hover:bg-cyan-100 dark:border-cyan-700 dark:bg-cyan-950/60 dark:text-cyan-200 dark:hover:bg-cyan-900/60"
              >
                清除定位，查看待处置风险
              </button>
            </div>
          ) : !selectedId || (!detail && !loadingDetail) ? (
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
                    <span className="text-xs text-slate-500 dark:text-slate-400">{kindLabel(detail)}</span>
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
                  <h2 className="text-base font-bold text-slate-900 dark:text-slate-100">{riskTitle(detail,detail.evidences[0])}</h2>
                  {ports && (
                    <div className="space-y-2 py-2">
                      <div className="flex flex-wrap gap-2" role="group" aria-label={ports[0].documentPath ? "按文档入口查看证据" : "按观测端口查看证据"}>
                        {ports.map(p=>(
                          <button key={p.id} type="button" aria-pressed={p.id===selectedId} disabled={saving}
                            onClick={()=>{setSelectedId(p.id);setFeedback(null);}}
                            className="rounded-lg border border-slate-200 px-3 py-2 text-xs font-medium text-slate-600 hover:border-cyan-500 aria-pressed:border-cyan-500 aria-pressed:bg-cyan-50 aria-pressed:text-cyan-800 dark:border-slate-700 dark:text-slate-300 dark:aria-pressed:border-cyan-500 dark:aria-pressed:bg-cyan-950 dark:aria-pressed:text-cyan-200">
                            <span className="break-all">{p.documentPath ?? (p.port ? "端口 "+p.port : "端口未记录")}</span> · {p.hits} 次
                          </button>
                        ))}
                      </div>
                      <p className="text-xs leading-5 text-slate-500 dark:text-slate-400">{ports[0].documentPath
                        ? "同一应用的文档入口已合并展示。下方证据和处置操作仅针对选中的入口。"
                        : "同一路径的同类命中已合并展示。下方证据和处置操作仅针对选中的端口记录。"}</p>
                    </div>
                  )}
                  {onIncident && detail.incidents?.map(incident=><button type="button" key={incident.id}
                    className="block break-all text-left text-xs text-cyan-700 hover:underline dark:text-cyan-300"
                    onClick={()=>onIncident(incident.id)}>
                    关联事件 · {incident.businessName} · {incident.id.slice(-8)} · {stages[incident.stage]} →
                  </button>)}
                  {guide&&<AlertExplanation provider={guide.provider} rule={guide.key} watch={detail.rule.code===UTF8_WATCH}/>}
                  {detail.review && (
                    <div className="text-sm leading-6 text-slate-600 dark:text-slate-300">
                      <strong className="mr-2">置信度 · {CONFIDENCE[detail.review.confidence]}</strong>
                      {detail.review.reason}
                      {detail.rule.code==="SECRET_KEY_RESPONSE_LEAK" && !!detail.evidences[0]?.matchedPaths.length && (
                        <div className="mt-1 break-all text-xs leading-5">
                          最新命中位置 · {detail.evidences[0].matchedPaths.slice(0,4).map(path =>
                            path === "$raw" ? "响应正文（无字段路径）" : path).join("、")}
                          {detail.evidences[0].matchedPaths.length > 4 && " 等，详见证据"}
                        </div>
                      )}
                      {detail.rule.code===HEADER_RULE && detail.evidences[0] &&
                        <span className="ml-2 text-xs">最近检测 {formatDateTime(detail.evidences[0].occurredAt)}</span>}
                    </div>
                  )}
                  <div className="font-mono text-xs text-slate-600 dark:text-slate-400">
                    {detail.endpoint.method} {detail.asset.host}{detail.endpoint.normalizedPath}
                    {detail.endpoint.observedPort > 0 && ` · 观测端口 ${detail.endpoint.observedPort}`} · 规则 {guide?detail.rule.name:detail.rule.code}
                  </div>
                </div>
                {onInspectInGraph && (
                  <button
                    type="button"
                    onClick={() =>
                      onInspectInGraph({ factId: detail.id, assetId: detail.assetId, dataType: firstDataType })
                    }
                    className="inline-flex items-center gap-1.5 rounded-lg border border-cyan-500 bg-cyan-50 px-3 py-1.5 text-xs font-semibold text-cyan-800 hover:bg-cyan-100 dark:border-cyan-700 dark:bg-cyan-950/60 dark:text-cyan-200 dark:hover:bg-cyan-900/60"
                  >
                    <Network className="h-3.5 w-3.5" />
                    关联溯源
                  </button>
                )}
              </div>

              {detail.evidences[0]?.bulk && (
                <div className="space-y-2">
                  <BulkEvidence evidence={detail.evidences[0]} onOpen={setSelectedEvidenceId} />
                  <p className="text-xs leading-5 text-slate-600 dark:text-slate-300">
                    命中仅表明读取量达到阈值。核对调用方权限和业务用途，授权范围内的必要返回可登记为合法访问，超出授权范围才需按疑似越权核查。
                  </p>
                </div>
              )}
              {detail.rule.code.startsWith("BEHAVIOR_") && <BehaviorDetail endpointId={detail.endpointId} />}

              <div className="rounded-lg border border-emerald-200 bg-emerald-50/70 p-3.5 text-sm dark:border-emerald-900 dark:bg-emerald-950/30">
                <div className="mb-1 flex items-center gap-1.5 text-xs font-bold text-emerald-800 dark:text-emerald-300">
                  <ShieldCheck className="h-4 w-4" />
                  风险知识库修复建议
                </div>
                <p className="text-slate-800 dark:text-slate-200">{detail.rule.code===WEAK_RULE && detail.status==="observing"
                  ? "仅保留提交记录。请按时间核对认证日志中的业务结果，注意区分参数错误、验证码失败和实际登录成功。"
                  : detail.rule.code===AUTH_REVIEW && detail.status==="observing" ? AUTH_GUIDANCE :
                  detail.rule.code==="SECRET_KEY_RESPONSE_LEAK" && detail.status!=="confirmed" && detail.evidences[0]?.matchedDataTypes.includes("private_key")
                    ? "请由应用负责人在受控环境核对构建产物和密钥用途。确认包含有效私钥后立即撤销并轮换，移除前端材料并清理缓存。"
                    : guide?guide.check+guide.action:detail.rule.remediation}</p>
              </div>

              <div className="space-y-3 rounded-lg border border-slate-200 bg-slate-50/70 p-3.5 dark:border-slate-800 dark:bg-slate-950/60">
                <div className="text-xs font-semibold text-slate-700 dark:text-slate-300">研判与闭环处置</div>
                <FactKnowledge ruleCode={detail.rule.code} key={detail.id+":"+detail.reopenCount} id={detail.id} cycle={detail.reopenCount??0}
                  binding={detail.knowledge??null} fixed={detail.status==="fixed"}
                  onChange={knowledge=>setDetail(prev=>prev?.id===detail.id&&prev.reopenCount===detail.reopenCount?{...prev,knowledge}:prev)}/>
                <FactVerification
                  key={detail.id+"-"+(detail.verifications?.[0]?.time ?? detail.status)}
                  fact={detail}
                  saving={saving}
                  onSave={(verification,assignee)=>handleTriage(verification.step==="passed"?"fixed":"confirmed",false,verification,assignee)}
                />
                <Input
                  size="md"
                  type="text"
                  value={note}
                  onChange={(e) => setNote(e.target.value)}
                  placeholder="内部处置备注或加白原因（不写入报告）"
                />
                <div className="flex flex-wrap items-center gap-2">
                  <button className="rounded-lg border px-3 py-2 text-xs disabled:opacity-50" disabled={saving||!note.trim()}
                    onClick={()=>void handleTriage("false_positive")}>业务访问合法 · 仅本次</button>
                  {!!detail.reviewFields?.length && <>
                    <Select ariaLabel="误识别字段" size="sm" className="max-w-xs" value={fieldId} onChange={setFieldId}
                      options={[{value:"",label:"选择误识别字段"},...detail.reviewFields.map(f=>({value:f.id,label:`${getDataTypeLabel(f.dataType)} · ${f.direction} · ${f.jsonPath}`}))]}/>
                    <button disabled={saving||!note.trim()||!fieldId} className="rounded-lg border px-3 py-2 text-xs disabled:opacity-50"
                      onClick={async()=>{
                        const f=detail.reviewFields?.find(x=>x.id===fieldId);
                        if(!f)return;
                        setSaving(true);
                        try{
                          await apiFetch("/api/v1/facts/"+detail.id,{method:"PATCH",body:JSON.stringify({
                            correction:{id:f.id,revision:f.reviewRevision},resolutionNote:note.trim()})});
                          if(validDetailIdRef.current===detail.id)await loadDetail(detail.id);
                          await loadFacts();
                          setFeedback({type:"ok",text:"已排除此端口的字段，独立证据保留，未加白"});
                        }catch(e){setFeedback({type:"err",text:e instanceof Error?e.message:"纠错失败"});}
                        finally{setSaving(false);}
                      }}>字段识别错误</button>
                  </>}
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
                  {detail.status!=="confirmed" && detail.status!=="fixed" && <button
                    type="button"
                    disabled={saving}
                    onClick={() => void handleTriage("fixed")}
                    className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-emerald-700 disabled:opacity-50"
                  >
                    <CheckCircle2 className="h-3.5 w-3.5" />
                    标记已修复
                  </button>}
                  <button
                    type="button"
                    disabled={saving}
                    onClick={() => void handleTriage("accepted")}
                    className="rounded-lg border border-amber-400 bg-amber-50 px-3 py-1.5 text-xs font-semibold text-amber-800 hover:bg-amber-100 disabled:opacity-50 dark:border-amber-700 dark:bg-amber-950/60 dark:text-amber-300"
                  >
                    风险接受
                  </button>
                </div>
              </div>

              <div className="space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2 text-xs font-semibold text-slate-700 dark:text-slate-300">
                  <span className="inline-flex items-center">
                    证据时间线（最近 {detail.evidences.length} 条）
                    <TermTooltip termKey="masked_evidence" />
                  </span>
                  <span className="inline-flex items-center text-slate-500 dark:text-slate-400">
                    {["passive_traffic","both"].includes(detail.source)&&<button type="button" className="mr-3 rounded-lg border border-slate-200 px-3 py-2 text-cyan-700 dark:border-slate-700 dark:text-cyan-400"
                      onClick={()=>setCompareFact(detail.id)}>查看同接口其他样本</button>}
                    点证据查看本次留存内容
                    <TermTooltip termKey="ephemeral_plaintext" />
                  </span>
                </div>
                <PageViewport page={safeEvidencePage} pageSize={evidencePageSize} total={evidenceTotal}>
                  {detail.evidences.length === 0 ? (
                  <div className="rounded-lg border border-dashed border-slate-300 p-6 text-center text-xs text-slate-500 dark:border-slate-700 dark:text-slate-400">
                    暂无脱敏证据样本
                  </div>
                ) : (
                  <div className="divide-y divide-slate-200 overflow-hidden rounded-lg border border-slate-200 bg-white dark:divide-slate-800 dark:border-slate-800 dark:bg-slate-950/60">
                    {pagedEvidences.map((ev) => {
                      const isSelected = selectedEvidenceId === ev.id;
                      const review = evidenceReview(ev.summary);
                      const reason = detail.rule.code==="STACK_TRACE_LEAK" ? review?.reason ??
                        (detail.status==="observing" && detail.title.includes("默认错误页") ? "Spring 默认错误页，未见堆栈证据" : undefined)
                        : (ev.summary as { behavior?: { reason: string } } | null)?.behavior?.reason;
                      const hop = (ev.summary as {
                        plaintextHttp?: { scope: "loopback" | "non_loopback"; destinationPort: number; basis?: "verified_configuration" };
                      } | null)?.plaintextHttp;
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
                              {ev.httpStatus?"HTTP "+ev.httpStatus:"未提供状态码"}
                            </span>
                            <span className="shrink-0 text-slate-600 dark:text-slate-300">
                              {(ev.authType==="none" ? evidenceAuthHint(ev.summary) : undefined) ?? AUTH_TYPE_LABEL[ev.authType] ?? ev.authType}
                            </span>
                            {ev.agent?.name && <span className="text-xs text-slate-500 dark:text-slate-400">{ev.agent.name}</span>}
                            {hop && (
                              <span className="shrink-0 rounded bg-amber-100 px-1.5 py-0.5 font-medium text-amber-900 dark:bg-amber-950 dark:text-amber-200">
                                {hop.scope === "loopback" ? "本机回环" : "非回环"}明文 HTTP · 端口 {hop.destinationPort}{hop.basis === "verified_configuration" ? " · 历史命中与配置核验" : ""}
                              </span>
                            )}
                            {(ev.webSource||ev.sourceIp)&&<span className="break-all font-mono">来源 IP {ev.webSource?.ip??ev.sourceIp}</span>}
                            {ev.visitId&&<RequestPath visit={ev.visitId}/>}
                            {ev.webSource?.mode==="unverified"&&<span>来源待核实</span>}
                            {ev.webSource&&<SourceBlock key={ev.id} source={ev.webSource} reason={detail.rule.name+" · "+detail.asset.host}/>}
                            {ev.actorHash && (
                              <span className="shrink-0 font-mono text-[11px] text-slate-500 dark:text-slate-400">
                                Actor:{ev.actorHash.slice(0, 10)}
                              </span>
                            )}
                            <div className="flex flex-wrap items-center gap-1">
                              {detail.disputedEvidence?.includes(ev.id)&&<span className="text-amber-600 dark:text-amber-400">历史匹配 · 涉及已排除或待复核字段</span>}
                              {ev.matchedDataTypes.map((dt) => (
                                <span
                                  key={dt}
                                  className="rounded border border-rose-300 bg-rose-100 px-1.5 py-0.5 text-[11px] font-semibold text-rose-800 dark:border-rose-800 dark:bg-rose-950/70 dark:text-rose-300"
                                >
                                  {review?.keyEvidence && (dt==="private_key" || dt==="secret_key") && review.keyEvidence.startsWith("pem_")===(dt==="private_key")
                                    ? KEY_LABEL[review.keyEvidence] : dt==="private_key" && detail.status!=="confirmed" ? "私钥特征" : historicalNumberLabel(dt,ev.matchedPaths) ?? getDataTypeLabel(dt)}
                                </span>
                              ))}
                              <span className="rounded bg-slate-100 px-1.5 py-0.5 font-medium text-slate-700 dark:bg-slate-800/80 dark:text-slate-300">
                                {detail.source==="external"?review?.reason:reason || `命中 ${ev.matchedCount} 条`}
                              </span>
                            </div>
                            {ev.packetAvailable ? (
                              <span className="rounded border border-cyan-300 px-2 py-0.5 text-xs text-cyan-800 dark:border-cyan-800 dark:text-cyan-200">{ev.external?.source??"已留存报文 · 按权限查看明文"}</span>
                            ) : ev.businessAvailable ? (
                              <span className="rounded border border-cyan-300 px-2 py-0.5 text-xs text-cyan-800 dark:border-cyan-800 dark:text-cyan-200">业务原值可查</span>
                            ) : ev.ephemeralAvailable ? (
                              <span className="inline-flex shrink-0 items-center gap-1 rounded border border-cyan-300 bg-cyan-50 px-1.5 py-0.5 text-[11px] font-medium text-cyan-800 dark:border-cyan-800 dark:bg-cyan-950/60 dark:text-cyan-300">
                                <Eye className="h-3 w-3" />
                                完整报文
                              </span>
                            ) : (
                              <span className="shrink-0 rounded bg-slate-100 px-1.5 py-0.5 font-medium text-slate-700 dark:bg-slate-800 dark:text-slate-300">
                                {missingLabels[ev.unavailable??"summary"]}
                              </span>
                            )}
                            {ev.bulk?.phones?.distinct && (
                              <span className="text-xs font-semibold text-cyan-700 dark:text-cyan-300">
                                本次去重手机号 {ev.bulk.phones.distinct} 个{ev.bulk.phones.inferred ? "（推算）" : ""}
                              </span>
                            )}
                            {review?.relatedRules?.length ? (
                              <div className="mt-1 break-words text-xs leading-5 text-slate-600 dark:text-slate-300">
                                同一请求关联规则 · {review.relatedRules.map(code => RESPONSE_LABELS[code] ?? code).join("、")}
                              </div>
                            ) : null}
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
                </PageViewport>
                <Pagination label="证据时间线分页"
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

      {detail && compareFact===detail.id && <EndpointPackets key={detail.id} compareFact={detail.id}
        endpoint={{...detail.endpoint,id:detail.endpointId,host:detail.asset.host}} close={()=>setCompareFact("")}/>}
      {detail && (
        <EvidenceDetailDrawer
          factId={detail.id}
          endpointId={detail.endpointId}
          requestMethod={detail.endpoint.method}
          requestPath={detail.endpoint.normalizedPath}
          evidences={detail.evidences}
          selectedEvidenceId={selectedEvidenceId}
          onSelectEvidence={setSelectedEvidenceId}
          onClose={() => setSelectedEvidenceId(null)}
          onEvidenceShredded={handleEvidenceShredded}
        />
      )}
    </div>
  );
}
