"use client";

import React from "react";
import {
  AUTH_TYPE_LABEL,
  type OverviewResponse,
} from "@/lib/ui-types";
import { TermTooltip } from "@/components/ui/TermTooltip";

interface OverviewChartsProps {
  data: OverviewResponse;
}

export const SEV_CONFIG = [
  { key: "critical", label: "严重", stroke: "#f43f5e", dot: "bg-rose-500" },
  { key: "high", label: "高危", stroke: "#f97316", dot: "bg-orange-500" },
  { key: "medium", label: "中危", stroke: "#f59e0b", dot: "bg-amber-500" },
  { key: "low", label: "低危", stroke: "#0ea5e9", dot: "bg-sky-500" },
] as const;

const AUTH_COLORS: Record<string, string> = {
  none: "bg-rose-500 dark:bg-rose-400",
  bearer: "bg-cyan-500 dark:bg-cyan-400",
  bearer_jwt: "bg-cyan-600 dark:bg-cyan-400",
  api_key: "bg-teal-500 dark:bg-teal-400",
  cookie: "bg-amber-500 dark:bg-amber-400",
  basic: "bg-orange-500 dark:bg-orange-400",
  oauth2: "bg-emerald-500 dark:bg-emerald-400",
  unknown: "bg-slate-400 dark:bg-slate-500",
};

const RADIUS = 44;
const CIRCUMFERENCE = 2 * Math.PI * RADIUS;

export function OverviewCharts({ data }: OverviewChartsProps) {
  const { severityBreakdown, recentTrend, authBreakdown, statusBreakdown } = data;

  // 1. Severity Donut segments
  const sevTotal =
    severityBreakdown.critical +
    severityBreakdown.high +
    severityBreakdown.medium +
    severityBreakdown.low;

  let accLength = 0;
  const donutSegments = SEV_CONFIG.map((cfg) => {
    const count = severityBreakdown[cfg.key];
    const ratio = sevTotal > 0 ? count / sevTotal : 0;
    const segLen = ratio * CIRCUMFERENCE;
    const offset = -accLength;
    accLength += segLen;
    return { ...cfg, count, pct: Math.round(ratio * 100), segLen, offset };
  });

  // Auth breakdown & closure rate
  const authTotal = authBreakdown.reduce((s, a) => s + a.count, 0);
  const authNoneCount = authBreakdown.find((a) => a.authType === "none")?.count ?? 0;
  const authNonePct = authTotal > 0 ? Math.round((authNoneCount / authTotal) * 100) : 0;
  const sortedAuth = [...authBreakdown].sort((a, b) =>
    a.authType === "none" ? -1 : b.authType === "none" ? 1 : b.count - a.count
  );

  const activeCount = statusBreakdown.open + statusBreakdown.reopened + statusBreakdown.confirmed;
  const fixedCount = statusBreakdown.fixed;
  const otherClosed = statusBreakdown.false_positive + statusBreakdown.accepted;
  const closedCount = fixedCount + otherClosed;
  const statusTotal = activeCount + closedCount;
  const closurePct = statusTotal > 0 ? Math.round((closedCount / statusTotal) * 100) : 0;

  return (
    <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
      {/* Card 1: Severity Donut */}
      <div className="rounded-xl border border-slate-200 bg-white p-4 shadow-sm dark:border-slate-800 dark:bg-slate-900">
        <div className="mb-3 flex items-center justify-between">
          <div className="flex items-center text-sm font-semibold text-slate-900 dark:text-slate-100">
            <span>风险严重度分布</span>
            <TermTooltip termKey="risk_fact" />
          </div>
          <span className="text-[11px] text-slate-500 dark:text-slate-400">活跃事实占比</span>
        </div>
        <div className="flex items-center gap-5">
          <div className="relative h-28 w-28 shrink-0">
            <svg viewBox="0 0 120 120" className="h-full w-full -rotate-90">
              <circle
                cx={60}
                cy={60}
                r={RADIUS}
                fill="none"
                strokeWidth={13}
                className="stroke-slate-100 dark:stroke-slate-800"
              />
              {donutSegments.map(
                (seg) =>
                  seg.segLen > 0 && (
                    <circle
                      key={seg.key}
                      cx={60}
                      cy={60}
                      r={RADIUS}
                      fill="none"
                      stroke={seg.stroke}
                      strokeWidth={13}
                      strokeDasharray={`${seg.segLen} ${CIRCUMFERENCE}`}
                      strokeDashoffset={seg.offset}
                    />
                  )
              )}
            </svg>
            <div className="pointer-events-none absolute inset-0 flex flex-col items-center justify-center">
              <span className="text-xl font-bold tabular-nums text-slate-900 dark:text-slate-100">
                {sevTotal}
              </span>
              <span className="text-[10px] text-slate-500 dark:text-slate-400">活跃总数</span>
            </div>
          </div>
          <div className="flex-1 space-y-2">
            {donutSegments.map((seg) => (
              <div key={seg.key} className="flex items-center justify-between text-xs">
                <span className="flex items-center gap-2 text-slate-700 dark:text-slate-300">
                  <span className={`h-2 w-2 rounded-full ${seg.dot}`} />
                  {seg.label}
                </span>
                <span className="tabular-nums text-slate-900 dark:text-slate-100">
                  <span className="font-semibold">{seg.count}</span>
                  <span className="ml-1.5 text-[11px] text-slate-400 dark:text-slate-500">
                    {seg.pct}%
                  </span>
                </span>
              </div>
            ))}
          </div>
        </div>
      </div>

      <RiskTrend recentTrend={recentTrend} />

      {/* Auth Coverage & Closure Rate */}
      <div className="flex flex-col justify-between gap-4 rounded-xl border border-slate-200 bg-white p-4 shadow-sm dark:border-slate-800 dark:bg-slate-900">
        {/* Upper: Auth Coverage */}
        <div>
          <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center text-xs font-semibold text-slate-900 dark:text-slate-100">
              <span>接口鉴权覆盖</span>
              <TermTooltip termKey="auth_none" />
            </div>
            <span className="text-xs font-semibold tabular-nums text-rose-600 dark:text-rose-400">
              未识别常规凭据 {authNonePct}%（{authNoneCount}/{authTotal}）
            </span>
          </div>
          <div className="flex h-2.5 w-full overflow-hidden rounded-full bg-slate-100 dark:bg-slate-800">
            {sortedAuth.map((item) => {
              const w = authTotal > 0 ? (item.count / authTotal) * 100 : 0;
              if (w <= 0) return null;
              return (
                <div
                  key={item.authType}
                  style={{ width: `${w}%` }}
                  title={`${AUTH_TYPE_LABEL[item.authType] ?? item.authType}: ${item.count}`}
                  className={AUTH_COLORS[item.authType] ?? "bg-slate-400"}
                />
              );
            })}
          </div>
          <div className="mt-3 flex flex-wrap gap-x-3 gap-y-2 text-[11px] text-slate-500 dark:text-slate-400">
            {sortedAuth.slice(0, 4).map((item) => (
              <span key={item.authType} className="inline-flex items-center gap-1 tabular-nums">
                <span
                  className={`h-1.5 w-1.5 rounded-full ${AUTH_COLORS[item.authType] ?? "bg-slate-400"}`}
                />
                {AUTH_TYPE_LABEL[item.authType] ?? item.authType} {item.count}
              </span>
            ))}
          </div>
        </div>

        {/* Lower: Closure Rate */}
        <div className="border-t border-slate-100 pt-4 dark:border-slate-800">
          <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center text-xs font-semibold text-slate-900 dark:text-slate-100">
              <span>处置闭环率</span>
              <TermTooltip termKey="closure_rate" />
            </div>
            <span className="text-xs font-semibold tabular-nums text-emerald-600 dark:text-emerald-400">
              {closurePct}%（{closedCount}/{statusTotal}）
            </span>
          </div>
          <div className="flex h-2.5 w-full overflow-hidden rounded-full bg-slate-100 dark:bg-slate-800">
            {statusTotal > 0 && (
              <>
                <div
                  style={{ width: `${(fixedCount / statusTotal) * 100}%` }}
                  title={`已修复: ${fixedCount}`}
                  className="bg-emerald-500 dark:bg-emerald-400"
                />
                <div
                  style={{ width: `${(otherClosed / statusTotal) * 100}%` }}
                  title={`误报/接受: ${otherClosed}`}
                  className="bg-slate-400 dark:bg-slate-500"
                />
                <div
                  style={{ width: `${(activeCount / statusTotal) * 100}%` }}
                  title={`待处置活跃: ${activeCount}`}
                  className="bg-rose-500 dark:bg-rose-400"
                />
              </>
            )}
          </div>
          <div className="mt-3 flex flex-wrap gap-x-3 gap-y-2 text-[11px] tabular-nums text-slate-500 dark:text-slate-400">
            <span className="inline-flex items-center gap-1">
              <span className="h-1.5 w-1.5 rounded-full bg-emerald-500" />
              已修复 {fixedCount}
            </span>
            <span className="inline-flex items-center gap-1">
              <span className="h-1.5 w-1.5 rounded-full bg-slate-400" />
              误报/接受 {otherClosed}
            </span>
            <span className="inline-flex items-center gap-1">
              <span className="h-1.5 w-1.5 rounded-full bg-rose-500" />
              活跃 {activeCount}
            </span>
          </div>
        </div>
      </div>
    </div>
  );
}

export function RiskTrend({ recentTrend }: Pick<OverviewResponse, "recentTrend">) {
  // 7-day trend SVG coordinates (viewBox 320x140)
  const trend = recentTrend.slice(-7);
  const maxEv = Math.max(1, ...trend.map((d) => d.evidences));
  const maxFacts = Math.max(1, ...trend.map((d) => d.newFacts));
  const padX = 24;
  const chartTop = 18;
  const chartBottom = 114;
  const chartH = chartBottom - chartTop;
  const slotW = trend.length > 0 ? (320 - padX * 2) / trend.length : 0;

  const trendPoints = trend.map((pt, idx) => {
    const cx = padX + slotW * idx + slotW / 2;
    const barH = Math.max(pt.evidences > 0 ? 4 : 0, (pt.evidences / maxEv) * (chartH * 0.78));
    const lineY = chartBottom - (pt.newFacts / maxFacts) * (chartH * 0.9);
    return { ...pt, cx, barH, barY: chartBottom - barH, lineY, label: pt.date.slice(5) };
  });
  const polylinePts = trendPoints.map((p) => `${p.cx.toFixed(1)},${p.lineY.toFixed(1)}`).join(" ");

  return (
    <div className="rounded-xl border border-slate-200 bg-white p-4 shadow-sm dark:border-slate-800 dark:bg-slate-900">
      <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
        <span className="text-sm font-semibold text-slate-900 dark:text-slate-100">
          近 7 日新发现趋势
        </span>
        <div className="flex items-center gap-3 text-[11px] text-slate-500 dark:text-slate-400">
          <span className="inline-flex items-center gap-1">
            <span className="h-2 w-2 rounded-sm bg-slate-300 dark:bg-slate-700" />
            证据数
          </span>
          <span className="inline-flex items-center gap-1">
            <span className="h-2 w-2 rounded-full bg-cyan-500" />
            新增事实
          </span>
        </div>
      </div>
      {trendPoints.length === 0 ? (
        <div className="flex h-32 items-center justify-center text-xs text-slate-400 dark:text-slate-500">
          暂无近 7 日趋势数据
        </div>
      ) : (
        <svg viewBox="0 0 320 140" className="h-32 w-full" aria-label="近 7 日新增事实与证据数">
          {[0, 0.5, 1].map((t) => {
            const y = chartTop + chartH * t;
            return (
              <line
                key={t}
                x1={12}
                x2={308}
                y1={y}
                y2={y}
                strokeDasharray="2 3"
                className="stroke-slate-200 dark:stroke-slate-800"
                strokeWidth={1}
              />
            );
          })}
          {trendPoints.map((p) => (
            <g key={p.date}>
              <rect
                x={p.cx - 9}
                y={p.barY}
                width={18}
                height={p.barH}
                rx={3}
                className="fill-slate-200 dark:fill-slate-700/80"
              >
                <title>{`${p.date} 证据 ${p.evidences} / 新增事实 ${p.newFacts}`}</title>
              </rect>
              <text
                x={p.cx}
                y={132}
                textAnchor="middle"
                className="fill-slate-500 text-[10px] dark:fill-slate-400"
              >
                {p.label}
              </text>
            </g>
          ))}
          {trendPoints.length > 1 && (
            <polyline
              fill="none"
              stroke="#06b6d4"
              strokeWidth={2}
              strokeLinecap="round"
              strokeLinejoin="round"
              points={polylinePts}
            />
          )}
          {trendPoints.map((p) => (
            <circle
              key={`dot-${p.date}`}
              cx={p.cx}
              cy={p.lineY}
              r={3.2}
              className="fill-cyan-500 stroke-white dark:fill-cyan-400 dark:stroke-slate-900"
              strokeWidth={1.5}
            >
              <title>{`${p.date} 新增事实 ${p.newFacts} · 证据 ${p.evidences}`}</title>
            </circle>
          ))}
        </svg>
      )}
    </div>
  );
}
