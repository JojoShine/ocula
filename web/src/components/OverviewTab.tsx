"use client";

import React, { useCallback, useEffect, useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  Database,
  Flame,
  Layers,
  Network,
  Radio,
  RefreshCw,
  RotateCcw,
  Shield,
  ShieldAlert,
  TrendingUp,
} from "lucide-react";
import {
  apiFetch,
  EXPOSURE_LABEL,
  FACT_STATUS_BADGE_CLASS,
  FACT_STATUS_LABEL,
  formatRelativeTime,
  getDataTypeLabel,
  LEVEL_BADGE_CLASS,
  SEVERITY_BADGE_CLASS,
  SEVERITY_LABEL,
  type NavTabId,
  type OverviewResponse,
} from "@/lib/ui-types";
import { TermTooltip } from "@/components/ui/TermTooltip";
import { OverviewCharts, RiskTrend, SEV_CONFIG } from "@/components/OverviewCharts";

export interface OverviewTabProps {
  sample?: OverviewResponse;
  onSelectFact?: (factId: string) => void;
  onNavigateTab?: (
    tab: NavTabId,
    context?: { assetId?: string; dataType?: string; factId?: string; ruleCode?: string }
  ) => void;
}

const OVERVIEW_VIEWS = [
  { id: "active", label: "待处置风险" },
  { id: "history", label: "历史与敏感数据" },
] as const;

const LEVEL_BAR_CLASS: Record<string, string> = {
  L4: "bg-rose-500 dark:bg-rose-400",
  L3: "bg-orange-500 dark:bg-orange-400",
  L2: "bg-amber-500 dark:bg-amber-400",
  L1: "bg-sky-500 dark:bg-sky-400",
};

export function OverviewTab({ sample, onSelectFact, onNavigateTab }: OverviewTabProps) {
  const [view, setView] = useState<(typeof OVERVIEW_VIEWS)[number]["id"]>("active");
  const [data, setData] = useState<OverviewResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const loadOverview = useCallback(async (isRefresh = false) => {
    if (isRefresh) setRefreshing(true);
    else setLoading(true);
    setError(null);
    try {
      const res = sample ?? await apiFetch<OverviewResponse>("/api/v1/overview");
      setData(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : "加载态势总览失败");
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  }, [sample]);

  useEffect(() => {
    void loadOverview(false);
  }, [loadOverview]);

  const handleFactClick = (factId: string) => {
    if (onSelectFact) onSelectFact(factId);
    else onNavigateTab?.("facts", { factId });
  };

  if (loading && !data) {
    return (
      <div className="h-full overflow-y-auto pb-6 w-full space-y-5">
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
          {Array.from({ length: 3 }).map((_, i) => (
            <div
              key={i}
              className="h-24 animate-pulse rounded-xl border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900"
            />
          ))}
        </div>
        <div className="h-44 animate-pulse rounded-xl border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900" />
      </div>
    );
  }

  if (error && !data) {
    return (
      <div className="w-full rounded-xl border border-rose-300 bg-rose-50 p-5 text-rose-800 dark:border-rose-800 dark:bg-rose-950/50 dark:text-rose-200">
        <div className="flex items-center justify-between gap-4">
          <div className="flex items-center gap-2 text-sm font-medium">
            <AlertTriangle className="h-4 w-4 shrink-0" />
            <span>{error}</span>
          </div>
          <button
            type="button"
            onClick={() => void loadOverview(false)}
            className="rounded-lg border border-rose-300 bg-white px-3 py-1.5 text-xs font-semibold text-rose-700 hover:bg-rose-100 dark:border-rose-700 dark:bg-slate-900 dark:text-rose-300"
          >
            重新加载
          </button>
        </div>
      </div>
    );
  }

  if (!data) return null;

  const { kpi, statusBreakdown, sensitiveDistribution, ruleHitBreakdown, topRiskyAssets, priorityFacts, governanceSummary } =
    data;
  const showGovernanceAlert = Boolean(
    governanceSummary &&
      (governanceSummary.expiringWhitelists > 0 ||
        governanceSummary.driftedWhitelists > 0 ||
        governanceSummary.zombieWhitelists > 0 ||
        governanceSummary.observeRulesCount > 0)
  );
  const closedCount = statusBreakdown.fixed + statusBreakdown.false_positive + statusBreakdown.accepted;
  const totalFacts =
    closedCount + statusBreakdown.open + statusBreakdown.reopened + statusBreakdown.confirmed;
  const closureRate = totalFacts > 0 ? Math.round((closedCount / totalFacts) * 100) : 0;
  const maxDistHits = Math.max(1, ...sensitiveDistribution.map((item) => item.totalHits));

  const showHistory = view === "history";
  const historyCards = [
    {
      label: "资产总数",
      term: "shadow_asset" as const,
      value: kpi.assetsTotal,
      sub: `影子 ${kpi.shadowAssets}`,
      subTone: "text-amber-600 dark:text-amber-400",
      icon: <Layers className="h-4 w-4 text-cyan-600 dark:text-cyan-400" />,
      onClick: () => onNavigateTab?.("assets"),
    },
    {
      label: "API 接口数",
      term: "shadow_api" as const,
      value: kpi.endpointsTotal,
      sub: `影子 ${kpi.shadowEndpoints}`,
      subTone: "text-amber-600 dark:text-amber-400",
      icon: <TrendingUp className="h-4 w-4 text-cyan-600 dark:text-cyan-400" />,
      onClick: () => onNavigateTab?.("assets"),
    },
    {
      label: "处置闭环率",
      term: "closure_rate" as const,
      value: `${closureRate}%`,
      sub: `已闭环 ${closedCount}/${totalFacts}`,
      subTone: "text-emerald-600 dark:text-emerald-400",
      icon: <CheckCircle2 className="h-4 w-4 text-emerald-500 dark:text-emerald-400" />,
      onClick: () => onNavigateTab?.("facts"),
    },
    {
      label: "敏感字段数",
      term: "sensitivity_level" as const,
      value: kpi.sensitiveFieldsTotal,
      sub: `${new Set(sensitiveDistribution.map((item) => item.dataType)).size} 种数据类型`,
      subTone: "text-slate-500 dark:text-slate-400",
      icon: <Database className="h-4 w-4 text-amber-500 dark:text-amber-400" />,
      onClick: () => onNavigateTab?.("graph"),
    },
    {
      label: "在线 Agent 数",
      term: "agent_modes" as const,
      value: kpi.onlineAgents,
      sub: kpi.onlineAgents > 0 ? "心跳正常" : "暂无在线探针",
      subTone:
        kpi.onlineAgents > 0
          ? "text-emerald-600 dark:text-emerald-400"
          : "text-slate-500 dark:text-slate-400",
      icon: (
        <Radio
          className={`h-4 w-4 ${
            kpi.onlineAgents > 0 ? "text-emerald-500 dark:text-emerald-400" : "text-slate-400"
          }`}
        />
      ),
      onClick: () => onNavigateTab?.("agents"),
    },
  ];

  const riskCounts = [
    { label: "待处置", value: kpi.openFactsTotal, icon: ShieldAlert, tone: "text-cyan-600 dark:text-cyan-400" },
    { label: "严重与高危", value: kpi.criticalHighFacts, icon: Flame, tone: "text-rose-500 dark:text-rose-400" },
    { label: "复发", value: kpi.reopenedFacts, icon: RotateCcw, tone: "text-amber-600 dark:text-amber-400" },
  ];

  const panel = showHistory ? (
    <section aria-label="历史与敏感数据" className="space-y-5">
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-3 xl:grid-cols-5">
        {historyCards.map((card) => (
          <div
            key={card.label}
            onClick={card.onClick}
            className="cursor-pointer rounded-xl border border-slate-200 bg-white p-3.5 shadow-sm transition-colors hover:border-cyan-400/70 dark:border-slate-800 dark:bg-slate-900 dark:hover:border-cyan-700"
          >
            <div className="flex items-center justify-between gap-1">
              <span className="inline-flex items-center text-xs font-medium text-slate-500 dark:text-slate-400">
                {card.label}
                <TermTooltip termKey={card.term} />
              </span>
              {card.icon}
            </div>
            <div className="mt-2 text-2xl font-bold tabular-nums text-slate-900 dark:text-slate-100">
              {card.value}
            </div>
            <div className={`mt-1 truncate text-[11px] font-medium ${card.subTone}`}>
              {card.sub}
            </div>
          </div>
        ))}
      </div>

      {/* 1b. Rules & Whitelists Governance Alert Banner */}
      {showGovernanceAlert && governanceSummary && (
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-amber-300/90 bg-amber-50/90 px-4 py-2.5 text-xs shadow-sm dark:border-amber-800/80 dark:bg-amber-950/35">
          <div className="flex flex-wrap items-center gap-2 text-amber-950 dark:text-amber-100">
            <span className="inline-flex items-center gap-1.5 font-semibold text-amber-900 dark:text-amber-200">
              <AlertTriangle className="h-4 w-4 shrink-0 text-amber-600 dark:text-amber-400" />
              规则与白名单治理提醒
            </span>
            {governanceSummary.driftedWhitelists > 0 && (
              <span className="rounded-md border border-rose-300 bg-rose-100 px-2 py-0.5 font-semibold text-rose-800 dark:border-rose-800 dark:bg-rose-950/70 dark:text-rose-300">
                已漂移白名单 {governanceSummary.driftedWhitelists}
              </span>
            )}
            {governanceSummary.expiringWhitelists > 0 && (
              <span className="rounded-md border border-amber-300 bg-white/80 px-2 py-0.5 font-semibold text-amber-800 dark:border-amber-800 dark:bg-slate-900/70 dark:text-amber-300">
                即将到期白名单 {governanceSummary.expiringWhitelists}
              </span>
            )}
            {governanceSummary.zombieWhitelists > 0 && (
              <span className="rounded-md border border-slate-300 bg-white/80 px-2 py-0.5 font-medium text-slate-700 dark:border-slate-700 dark:bg-slate-900/70 dark:text-slate-300">
                僵尸白名单 {governanceSummary.zombieWhitelists}
              </span>
            )}
            {governanceSummary.observeRulesCount > 0 && (
              <span className="rounded-md border border-violet-300 bg-violet-100/90 px-2 py-0.5 font-semibold text-violet-800 dark:border-violet-800 dark:bg-violet-950/70 dark:text-violet-300">
                观察中规则 {governanceSummary.observeRulesCount}
              </span>
            )}
          </div>
          <button
            type="button"
            onClick={() => onNavigateTab?.("collectors")}
            className="shrink-0 rounded-lg bg-amber-600 px-3 py-1.5 text-xs font-semibold text-white transition-colors hover:bg-amber-700 dark:bg-amber-500 dark:text-slate-950 dark:hover:bg-amber-400"
          >
            前往治理 →
          </button>
        </div>
      )}

      {/* 2. SVG Charts Row */}
      <OverviewCharts data={data} />

      {/* 3. Three-Column Ranking Cards */}
      <div className="grid grid-cols-1 gap-4 xl:grid-cols-3">
        {/* 3a. Sensitive Data Exposure */}
        <div className="rounded-xl border border-slate-200 bg-white p-4 shadow-sm sm:p-5 dark:border-slate-800 dark:bg-slate-900">
          <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center text-sm font-semibold text-slate-900 dark:text-slate-100">
              <span>敏感字段分布</span>
              <TermTooltip termKey="reverse_trace" />
            </div>
            <span className="text-[11px] text-slate-500 dark:text-slate-400">流量识别 · 点击溯源</span>
          </div>
          {sensitiveDistribution.length === 0 ? (
            <p className="py-8 text-center text-xs text-slate-400">暂无敏感字段识别记录</p>
          ) : (
            <div className="space-y-2.5">
              {sensitiveDistribution.map((item) => (
                <div
                  key={`${item.dataType}:${item.level}`}
                  onClick={() => onNavigateTab?.("graph", { dataType: item.dataType })}
                  className="cursor-pointer rounded-lg p-1.5 transition-colors hover:bg-slate-50 dark:hover:bg-slate-800/70"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                    <span className="flex items-center gap-1.5 font-medium text-slate-800 dark:text-slate-200">
                      <span
                        className={`rounded border px-1 py-0.5 text-[10px] font-semibold ${
                          LEVEL_BADGE_CLASS[item.level] ?? LEVEL_BADGE_CLASS.L1
                        }`}
                      >
                        {item.level}
                      </span>
                      {getDataTypeLabel(item.dataType)}
                    </span>
                    <span className="tabular-nums text-[11px] text-slate-500 dark:text-slate-400">
                      {item.endpointCount} 接口 · {item.totalHits} 命中
                    </span>
                  </div>
                  <div className="mt-2.5 h-1.5 w-full overflow-hidden rounded-full bg-slate-100 dark:bg-slate-800">
                    <div
                      style={{ width: `${Math.max(6, (item.totalHits / maxDistHits) * 100)}%` }}
                      className={`h-full rounded-full ${LEVEL_BAR_CLASS[item.level] ?? "bg-sky-500"}`}
                    />
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>

        {/* 3b. Top 6 Risky Rules */}
        <div className="rounded-xl border border-slate-200 bg-white p-4 shadow-sm sm:p-5 dark:border-slate-800 dark:bg-slate-900">
          <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center text-sm font-semibold text-slate-900 dark:text-slate-100">
              <span>历史规则命中 Top 6</span>
              <TermTooltip termKey="in_the_wild" />
            </div>
            <span className="text-[11px] text-slate-500 dark:text-slate-400">全部状态 · 累计触发</span>
          </div>
          {ruleHitBreakdown.length === 0 ? (
            <p className="py-8 text-center text-xs text-slate-400">暂无规则命中记录</p>
          ) : (
            <div className="space-y-2">
              {ruleHitBreakdown.slice(0, 6).map((rule) => (
                <div
                  key={rule.code}
                  onClick={() => onNavigateTab?.("facts", { ruleCode: rule.code })}
                  className="cursor-pointer rounded-lg border border-slate-100 p-3 transition-colors hover:border-slate-300 dark:border-slate-800 dark:hover:border-slate-700"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="truncate text-xs font-medium text-slate-900 dark:text-slate-100">
                      {rule.name}
                    </span>
                    <span
                      className={`shrink-0 rounded border px-1.5 py-0.5 text-[10px] font-semibold ${
                        SEVERITY_BADGE_CLASS[rule.severity] ?? SEVERITY_BADGE_CLASS.low
                      }`}
                    >
                      {SEVERITY_LABEL[rule.severity] ?? rule.severity}
                    </span>
                  </div>
                  <div className="mt-2 flex flex-wrap items-center justify-between gap-1 text-[11px] text-slate-500 dark:text-slate-400">
                    <div className="flex items-center gap-1.5">
                      {rule.owaspApiTag && (
                        <span className="rounded bg-slate-100 px-1.5 py-0.5 font-mono text-[10px] text-slate-600 dark:bg-slate-800 dark:text-slate-300">
                          {rule.owaspApiTag}
                        </span>
                      )}
                      {rule.inTheWild && (
                        <span className="inline-flex items-center gap-0.5 rounded bg-rose-100 px-1.5 py-0.5 text-[10px] font-semibold text-rose-700 dark:bg-rose-950/80 dark:text-rose-300">
                          <Flame className="h-2.5 w-2.5" />
                          在野
                        </span>
                      )}
                    </div>
                    <span className="tabular-nums">
                      {rule.factCount} 事实 · {rule.totalOccurrences} 次触发
                    </span>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>

        {/* 3c. Top 5 Risky Exposed Assets */}
        <div className="rounded-xl border border-slate-200 bg-white p-4 shadow-sm sm:p-5 dark:border-slate-800 dark:bg-slate-900">
          <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
            <span className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              资产概况 Top 5
            </span>
            <span className="text-[11px] text-slate-500 dark:text-slate-400">点击下钻资产</span>
          </div>
          {topRiskyAssets.length === 0 ? (
            <p className="py-8 text-center text-xs text-slate-400">暂无资产记录</p>
          ) : (
            <div className="space-y-2">
              {topRiskyAssets.slice(0, 5).map((asset) => (
                <div
                  key={asset.id}
                  onClick={() => onNavigateTab?.("assets", { assetId: asset.id })}
                  className="flex cursor-pointer items-center justify-between gap-2 rounded-lg border border-slate-100 p-3 transition-colors hover:border-cyan-300 dark:border-slate-800 dark:hover:border-cyan-800"
                >
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center gap-1.5">
                      <span className="truncate font-mono text-xs font-semibold text-slate-900 dark:text-slate-100">
                        {asset.host}
                      </span>
                      {asset.status === "shadow" && (
                        <span className="shrink-0 rounded bg-amber-100 px-1.5 py-0.5 text-[10px] font-semibold text-amber-800 dark:bg-amber-950/70 dark:text-amber-300">
                          影子
                        </span>
                      )}
                    </div>
                    <div className="mt-2 flex flex-wrap items-center gap-2 text-[11px] text-slate-500 dark:text-slate-400">
                      <span>{EXPOSURE_LABEL[asset.exposure] ?? asset.exposure}</span>
                      <span>·</span>
                      <span className="tabular-nums">{asset.endpointCount} 接口</span>
                      <span>·</span>
                      <span className="font-semibold tabular-nums text-rose-600 dark:text-rose-400">
                        {asset.openFactsCount} 活跃事实
                      </span>
                    </div>
                  </div>
                  <button
                    type="button"
                    title="在知识图谱中查看"
                    onClick={(e) => {
                      e.stopPropagation();
                      onNavigateTab?.("graph", { assetId: asset.id });
                    }}
                    className="shrink-0 rounded-md border border-slate-200 p-1.5 text-slate-500 transition-colors hover:border-cyan-400 hover:text-cyan-600 dark:border-slate-700 dark:text-slate-400 dark:hover:text-cyan-400"
                  >
                    <Network className="h-3.5 w-3.5" />
                  </button>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </section>
  ) : (
    <section aria-label="待处置风险" className="space-y-5">
      <div className="grid gap-4 xl:grid-cols-[1.25fr_1fr]">
        <div className="flex flex-col justify-between gap-6 rounded-xl border border-slate-200 bg-white bg-[radial-gradient(ellipse_at_top_right,rgba(14,165,233,0.09),transparent_65%)] p-5 dark:border-slate-800 dark:bg-slate-900">
          <dl className="grid grid-cols-3 gap-3">
            {riskCounts.map(({ label, value, icon: Icon, tone }) => (
              <div key={label}>
                <dt className="flex items-center gap-1.5 text-xs font-medium text-slate-600 dark:text-slate-300">
                  <Icon className={`h-4 w-4 shrink-0 ${tone}`} aria-hidden="true" />
                  {label}
                </dt>
                <dd className="mt-2 break-all text-2xl font-semibold tabular-nums tracking-tight sm:text-3xl">
                  {value.toLocaleString("zh-CN")}
                </dd>
              </div>
            ))}
          </dl>
          <div>
            <div className="mb-2 text-xs text-slate-500 dark:text-slate-400">待处置风险分布</div>
            <div className="flex h-2 gap-0.5 overflow-hidden rounded-full bg-slate-100 dark:bg-slate-800" aria-hidden="true">
              {SEV_CONFIG.map(({key,dot}) => data.severityBreakdown[key] > 0 &&
                <span key={key} className={dot} style={{flexGrow:data.severityBreakdown[key]}}/>)}
            </div>
            <div className="mt-3 flex flex-wrap gap-x-5 gap-y-2 text-xs text-slate-600 dark:text-slate-300">
              {SEV_CONFIG.map(({key,label,dot}) => (
                <span key={key} className="inline-flex items-center gap-1.5">
                  <span className={`size-2 rounded-full ${dot}`}/>{label}
                  <strong className="tabular-nums">{data.severityBreakdown[key]}</strong>
                </span>
              ))}
            </div>
          </div>
        </div>
        <RiskTrend recentTrend={data.recentTrend} />
      </div>

      <div className="rounded-xl border border-slate-200 bg-white shadow-sm dark:border-slate-800 dark:bg-slate-900">
        <div className="flex items-center justify-between border-b border-slate-200 px-4 py-3 dark:border-slate-800">
          <div className="flex items-center text-sm font-semibold text-slate-900 dark:text-slate-100">
            <span>优先处置风险</span>
            <TermTooltip termKey="priority_score" />
          </div>
          <button
            type="button"
            onClick={() => onNavigateTab?.("facts")}
            className="text-xs font-medium text-cyan-600 hover:underline dark:text-cyan-400"
          >
            查看风险台账 →
          </button>
        </div>
        {priorityFacts.length === 0 ? (
          <div className="flex flex-col items-center gap-3 py-10 text-sm text-slate-500 dark:text-slate-400">
            <Shield className="size-7" strokeWidth={1.5} aria-hidden="true"/>
            当前暂无待处置风险
          </div>
        ) : (
          <div className="divide-y divide-slate-100 dark:divide-slate-800">
            {priorityFacts.slice(0, 10).map((fact) => (
              <div
                key={fact.id}
                onClick={() => handleFactClick(fact.id)}
                className="flex cursor-pointer flex-wrap items-center justify-between gap-3 px-4 py-2.5 transition-colors hover:bg-slate-50 dark:hover:bg-slate-800/60"
              >
                <div className="min-w-0 flex-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="rounded bg-slate-900 px-1.5 py-0.5 font-mono text-[11px] font-bold tabular-nums text-white dark:bg-cyan-500/20 dark:text-cyan-300">
                      P {fact.priorityScore}
                    </span>
                    <span
                      className={`rounded border px-1.5 py-0.5 text-[10px] font-semibold ${
                        SEVERITY_BADGE_CLASS[fact.severity] ?? SEVERITY_BADGE_CLASS.low
                      }`}
                    >
                      {SEVERITY_LABEL[fact.severity] ?? fact.severity}
                    </span>
                    <span className="truncate text-xs font-semibold text-slate-900 dark:text-slate-100">
                      {fact.title}
                    </span>
                    <span
                      className={`rounded border px-1.5 py-0.5 text-[10px] font-medium ${
                        FACT_STATUS_BADGE_CLASS[fact.status] ?? FACT_STATUS_BADGE_CLASS.open
                      }`}
                    >
                      {FACT_STATUS_LABEL[fact.status] ?? fact.status}
                    </span>
                  </div>
                  <div className="mt-1 flex flex-wrap items-center gap-2 font-mono text-[11px] text-slate-500 dark:text-slate-400">
                    <span>{fact.asset.host}</span>
                    <span>
                      {fact.endpoint.method} {fact.endpoint.normalizedPath}
                    </span>
                    {fact.rule.owaspApiTag && <span>· {fact.rule.owaspApiTag}</span>}
                  </div>
                </div>
                <div className="shrink-0 text-right text-[11px] tabular-nums text-slate-500 dark:text-slate-400">
                  <div>命中 {fact.occurrenceCount} 次</div>
                  <div>{formatRelativeTime(fact.lastSeenAt)}</div>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </section>
  );

  return (
    <div className="h-full overflow-y-auto pb-6 w-full space-y-5">
      {/* Header Toolbar */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h2 className="sr-only">API 风险总览</h2>
        <div
          role="group"
          aria-label="总览视图"
          className="flex w-fit max-w-full flex-wrap gap-1 rounded-lg border border-slate-200 bg-slate-100 p-1 dark:border-slate-800 dark:bg-slate-900"
        >
          {OVERVIEW_VIEWS.map(({ id, label }) => (
            <button
              key={id}
              type="button"
              aria-pressed={view === id}
              onClick={() => setView(id)}
              className={`rounded-md px-3 py-1.5 text-xs font-semibold transition-colors ${
                view === id
                  ? "bg-white text-slate-900 shadow-sm dark:bg-slate-800 dark:text-slate-100"
                  : "text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-100"
              }`}
            >
              {label}
            </button>
          ))}
        </div>
        <button
          type="button"
          aria-label="刷新数据"
          onClick={() => void loadOverview(true)}
          disabled={refreshing}
          className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 shadow-sm transition-colors hover:bg-slate-100 disabled:opacity-60 dark:border-slate-800 dark:bg-slate-900 dark:text-slate-200 dark:hover:bg-slate-800"
        >
          <RefreshCw className={`h-3.5 w-3.5 ${refreshing ? "animate-spin" : ""}`} />
          <span className="hidden sm:inline">{refreshing ? "刷新中..." : "刷新数据"}</span>
        </button>
      </div>

      {panel}
    </div>
  );
}
