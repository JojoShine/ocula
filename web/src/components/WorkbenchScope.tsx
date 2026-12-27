"use client";

import { useEffect, useState, type ReactNode } from "react";
import { Activity, CircleAlert, Fingerprint, HardDrive, RefreshCw, RotateCcw, ShieldAlert, Siren } from "lucide-react";
import { apiFetch, formatDateTime, formatTraffic } from "@/lib/ui-types";
import { ServerErrors, type ErrorWindow } from "./ServerErrors";
import { Select } from "./ui/Select";
import styles from "./WorkbenchBoard.module.css";
import { WorkbenchHeading } from "./WorkbenchHeading";

const periods = [
  { value: "", label: "实时总览" },
  { value: "1", label: "近 1 小时" },
  { value: "24", label: "近 24 小时" },
  { value: "168", label: "近 7 天" },
];

type Scope = { business: string; hours: string };
type Counts = { requests: number; known: number; failures: number; sensitive: number; bytes: number; risks: number };
type Row = Counts & { path: string };
type TrendPoint = { at: number; requests: number; failures: number; bytes: number; sensitive: number };
type AttackBucket = { at: number; attempts: number; blocked: number; impacts: number };
type Report = {
  total: Counts;
  operation: Row[];
  security: Row[];
  trend: TrendPoint[];
  bucketMs: number;
  statusCodes: { success: number; redirect: number; clientErrors: number; failures: number; other: number };
  attacks: { total: number; attempts: number; blocked: number; impacts: number; buckets: AttackBucket[] };
  openIncidents: number;
  apiCount: number;
  businessInfo: {
    name: string;
    owner: string;
    environment: string;
    importance: string;
    hostCount: number;
    monitorCount: number;
  } | null;
  at: string;
};

const url = "/api/v1/workbench/scope";
const format = (n?: number) => (n == null ? "—" : n.toLocaleString("zh-CN"));
const compact = (n: number) => (n < 1000000 ? format(n) : n.toLocaleString("zh-CN", { notation: "compact", maximumFractionDigits: 1 }));

function formatSlot(at: number, hours: number) {
  const d = new Date(at);
  if (hours >= 168) {
    return `${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")} ${String(d.getHours()).padStart(2, "0")}:00`;
  }
  return d.toLocaleTimeString("zh-CN", { hour: "2-digit", minute: "2-digit", hour12: false });
}

const trendSeries = [
  ["requests", "请求量", "var(--accent)"],
  ["failures", "5xx", "var(--warn)"],
  ["bytes", "响应流量", "var(--blue)"],
  ["sensitive", "敏感数据响应", "var(--purple)"],
] as const;
type TrendField = (typeof trendSeries)[number][0];

export function WorkbenchScope({
  scope,
  change,
  children,
}: {
  scope: Scope;
  change: (scope: Scope) => void;
  children: (filters: ReactNode) => ReactNode;
}) {
  const [systems, setSystems] = useState<{ id: string; name: string }[]>([]);
  const [failed, setFailed] = useState(false);
  const [rev, setRev] = useState(0);

  useEffect(() => {
    const controller = new AbortController();
    apiFetch<{ businesses: typeof systems }>(url, { signal: controller.signal })
      .then(r => setSystems(r.businesses))
      .catch(() => {
        if (!controller.signal.aborted) setFailed(true);
      });
    return () => controller.abort();
  }, []);

  const { hours, business } = scope;
  const filters = (
    <div className="flex w-full min-w-0 items-center gap-2 sm:w-auto">
      <Select
        ariaLabel="看板业务"
        size="sm"
        className="min-w-0 flex-1 sm:w-48 sm:flex-none"
        disabled={failed}
        value={business}
        onChange={id => change({ business: id, hours: hours || "24" })}
        options={[{ value: "", label: failed ? "业务列表读取失败" : "全部业务" }, ...systems.map(s => ({ value: s.id, label: s.name }))]}
      />
      <Select
        ariaLabel="统计时段"
        size="sm"
        className="w-32"
        value={hours}
        options={periods}
        onChange={value => change({ business: value ? business : "", hours: value })}
      />
    </div>
  );

  if (!hours) return children(filters);

  const selectedBizName = systems.find(s => s.id === business)?.name;
  const periodLabel = periods.find(p => p.value === hours)?.label ?? `近 ${hours} 小时`;

  return (
    <section className={styles.surface}>
      <div className={styles.toolbar}>
        <WorkbenchHeading title={selectedBizName ? `${selectedBizName} · 业务看板` : "综合看板"}
          description="查看所选时段的请求、错误与风险变化，定位异常发生的时间。">
          <time dateTime={new Date().toISOString()}>{periodLabel}</time>
        </WorkbenchHeading>
        <aside className="order-last w-full lg:order-none lg:ml-auto lg:w-auto">{filters}</aside>
        <div>
          <button type="button" onClick={() => change({ business: "", hours: "" })}>
            <RotateCcw />实时总览
          </button>
          <button type="button" title="刷新" aria-label="刷新" onClick={() => setRev(n => n + 1)}>
            <RefreshCw />
          </button>
        </div>
      </div>
      <ScopedReport key={`${business}:${hours}:${rev}`} scope={scope} />
    </section>
  );
}

function ScopedTrend({
  trend,
  bucketMs,
  hours,
  field,
  onDrill,
}: {
  trend: TrendPoint[];
  bucketMs: number;
  hours: number;
  field: TrendField;
  onDrill?: (point: TrendPoint) => void;
}) {
  const [cursor, setCursor] = useState<number | null>(null);
  const max = Math.max(0, ...trend.map(p => p[field]));
  const display = field === "bytes" ? formatTraffic : compact;
  const [, name, color] = trendSeries.find(([k]) => k === field)!;

  if (!trend.some(p => p.requests)) {
    return <div className={styles.empty}>该时段未观测到 API 请求</div>;
  }

  const step = Math.max(1, 10 ** Math.floor(Math.log10(Math.max(1, max) / 4)));
  const scale = 4 * Math.max(1, Math.ceil(max / 4 / step)) * step;
  const x = (i: number) => ((i + 0.5) * 1000) / trend.length;
  const y = (n: number) => 240 - (240 * n) / scale;
  const line = trend.map((p, i) => `${i ? "L" : "M"}${x(i)},${y(p[field])}`).join(" ");
  const index = Math.min(cursor ?? trend.length - 1, trend.length - 1);
  const selected = trend[index];
  const left = `${x(index) / 10}%`;
  const rangeLabel = `${formatSlot(selected.at, hours)} – ${formatSlot(selected.at + bucketMs, hours)}`;

  const tickCount = 6;
  const tickIndices = Array.from({ length: tickCount + 1 }, (_, i) => Math.round((i * (trend.length - 1)) / tickCount));

  return (
    <div className={styles.plot} style={{ color }}>
      {[0, 1, 2, 3, 4].map(i => (
        <div key={i} className={styles.gridLine} style={{ top: `${i * 25}%` }}>
          <span>{display(((4 - i) * scale) / 4)}</span>
        </div>
      ))}
      <svg viewBox="0 0 1000 240" preserveAspectRatio="none" aria-hidden="true">
        <defs>
          <linearGradient id="scoped-area" x1="0" y1="0" x2="0" y2="1">
            <stop stopColor={color} stopOpacity=".32" />
            <stop offset="1" stopColor={color} stopOpacity=".015" />
          </linearGradient>
        </defs>
        <path d={`${line} L${x(trend.length - 1)},240 L${x(0)},240 Z`} fill="url(#scoped-area)" />
        <path d={line} stroke={color} strokeWidth="2.4" vectorEffect="non-scaling-stroke" strokeLinejoin="round" fill="none" />
        {field === "requests" &&
          trend.map(({ failures }, i) =>
            failures > 0 ? (
              <rect key={i} x={x(i) - 5} y={Math.min(238, y(failures))} height={Math.max(2, 240 - y(failures))} width={10} rx="1" fill="var(--warn)" />
            ) : null,
          )}
      </svg>
      <div className={styles.times}>
        {tickIndices.map((idx, i) => (
          <span key={i}>{formatSlot(trend[idx]?.at ?? 0, hours)}</span>
        ))}
      </div>
      <div
        className={styles.track}
        role="slider"
        tabIndex={0}
        aria-label={`按时段查看${name}`}
        aria-valuemin={1}
        aria-valuemax={trend.length}
        aria-valuenow={index + 1}
        aria-valuetext={`${rangeLabel} ${name} ${display(selected[field])}`}
        onClick={
          onDrill && (field === "failures" || field === "requests")
            ? e => {
                const rect = e.currentTarget.getBoundingClientRect();
                const i = Math.max(0, Math.min(trend.length - 1, Math.floor(((e.clientX - rect.left) * trend.length) / rect.width)));
                onDrill(trend[i]);
              }
            : undefined
        }
        onPointerMove={e => {
          const rect = e.currentTarget.getBoundingClientRect();
          setCursor(Math.max(0, Math.min(trend.length - 1, Math.floor(((e.clientX - rect.left) * trend.length) / rect.width))));
        }}
        onPointerLeave={e => {
          if (e.pointerType !== "touch") setCursor(null);
        }}
        onFocus={() => setCursor(i => i ?? trend.length - 1)}
        onBlur={() => setCursor(null)}
        onKeyDown={e => {
          const next = { ArrowLeft: index - 1, ArrowRight: index + 1, Home: 0, End: trend.length - 1 }[e.key];
          if (next !== undefined) {
            e.preventDefault();
            setCursor(Math.max(0, Math.min(trend.length - 1, next)));
          }
          if (e.key === "Escape") setCursor(null);
        }}
      >
        {cursor !== null && <div className={styles.guide} style={{ left }} />}
        <i style={{ left, top: `${y(selected[field]) / 2.4}%` }} />
        {cursor !== null && (
          <div className={styles.tooltip} style={{ left, transform: index >= trend.length / 2 ? "translateX(calc(-100% - 10px))" : "translateX(10px)" }}>
            {rangeLabel}
            <b>
              {name}　{display(selected[field])}
            </b>
            {field === "requests" && <b>5xx　{format(selected.failures)}</b>}
            {onDrill && (field === "failures" || field === "requests") && selected.failures > 0 && <b>点击查看该时段 5xx 明细</b>}
          </div>
        )}
      </div>
    </div>
  );
}

function ScopedStatusChart({
  codes,
  requests,
  periodLabel,
  onErrors,
}: {
  codes: Report["statusCodes"];
  requests: number;
  periodLabel: string;
  onErrors: () => void;
}) {
  const groups = [
    ["2xx 成功", codes.success, "var(--good)"],
    ["3xx 重定向", codes.redirect, "var(--blue)"],
    ["4xx 客户端错误", codes.clientErrors, "var(--warn)"],
    ["5xx 服务端错误", codes.failures, "var(--bad)"],
    ["其他 / 未知", codes.other, "var(--gap-color)"],
  ] as const;
  return (
    <section>
      <header>
        <h2>HTTP 响应分布</h2>
        <small>{periodLabel}</small>
      </header>
      {!requests ? (
        <div className={styles.empty}>暂无业务请求</div>
      ) : (
        <>
          <div className={styles.stack} aria-hidden="true">
            {groups.map(([name, n, color]) => (
              <i key={name} style={{ width: `${(100 * n) / requests}%`, background: color }} />
            ))}
          </div>
          <div className={styles.codes}>
            {groups.map(([name, n, color]) => (
              <div key={name}>
                <i style={{ background: color }} />
                {name.startsWith("5xx") ? <button onClick={onErrors}>{name} ↗</button> : name}
                <b>{compact(n)}</b>
                <small>{n > 0 && n / requests < 0.001 ? "<0.1" : +((100 * n) / requests).toFixed(1)}%</small>
              </div>
            ))}
          </div>
        </>
      )}
    </section>
  );
}

function ScopedAttackChart({
  attacks,
  bucketMs,
  hours,
  periodLabel,
}: {
  attacks: Report["attacks"];
  bucketMs: number;
  hours: number;
  periodLabel: string;
}) {
  const [index, setIndex] = useState<number>();
  const buckets = attacks.buckets;
  const peak = Math.max(1, ...buckets.map(h => h.attempts + h.blocked + h.impacts));
  const hovered = index === undefined ? undefined : buckets[index];
  const summary = hovered ?? attacks;

  return (
    <section>
      <header>
        <h2>攻击记录</h2>
        <small>{periodLabel}</small>
      </header>
      <div className={styles.attackCaption}>
        <b>{hovered ? `${formatSlot(hovered.at, hours)} – ${formatSlot(hovered.at + bucketMs, hours)}` : `共 ${format(attacks.total)} 条`}</b>
        <small>{hovered ? "该时段" : `单时段峰值 ${format(attacks.total ? peak : 0)}`}</small>
      </div>
      {attacks.total ? (
        <div className={styles.histogram} onPointerLeave={() => setIndex(undefined)}>
          {buckets.map((h, i) => (
            <div key={h.at} onPointerEnter={() => setIndex(i)} onPointerDown={() => setIndex(i)} data-selected={index === i}>
              <i style={{ height: `${(h.impacts / peak) * 100}%`, background: "var(--bad)" }} />
              <i style={{ height: `${(h.attempts / peak) * 100}%`, background: "var(--warn)" }} />
              <i style={{ height: `${(h.blocked / peak) * 100}%`, background: "var(--blue)" }} />
            </div>
          ))}
        </div>
      ) : (
        <div className={styles.empty}>{periodLabel}无攻击记录</div>
      )}
      <div className={styles.outcomes}>
        <span>
          <b style={{ color: "var(--blue)" }}>{compact(summary.blocked)}</b>已拦截
        </span>
        <span>
          <b style={{ color: "var(--warn)" }}>{compact(summary.attempts)}</b>未见成功证据
        </span>
        <span>
          <b style={{ color: "var(--bad)" }}>{compact(summary.impacts)}</b>已证实影响
        </span>
      </div>
    </section>
  );
}

function BarRanking({
  rows,
  security = false,
}: {
  rows: Row[];
  security?: boolean;
}) {
  const [opMode, setOpMode] = useState<"requests" | "failures" | "bytes">("requests");
  const [secMode, setSecMode] = useState<"risks" | "sensitive">("risks");

  const sorted = security
    ? [...rows]
        .filter(r => r[secMode] > 0)
        .sort((a, b) => b[secMode] - a[secMode])
        .slice(0, 8)
    : [...rows]
        .filter(r => r[opMode] > 0)
        .sort((a, b) => b[opMode] - a[opMode])
        .slice(0, 8);

  const metricKey = security ? secMode : opMode;
  const maxVal = Math.max(1, sorted[0]?.[metricKey] ?? 1);
  const barColor = security
    ? secMode === "risks"
      ? "var(--bad)"
      : "var(--purple)"
    : opMode === "failures"
      ? "var(--warn)"
      : opMode === "bytes"
        ? "var(--blue)"
        : "var(--accent)";

  return (
    <section className={styles.trend}>
      <header>
        <h2>{security ? "风险与敏感访问分布" : "接口访问排行"}</h2>
        <small>Top {sorted.length || 8}</small>
        <div className={styles.switches}>
          {security ? (
            <>
              <button type="button" aria-pressed={secMode === "risks"} onClick={() => setSecMode("risks")}>
                待处置风险
              </button>
              <button type="button" aria-pressed={secMode === "sensitive"} onClick={() => setSecMode("sensitive")}>
                敏感访问
              </button>
            </>
          ) : (
            <>
              <button type="button" aria-pressed={opMode === "requests"} onClick={() => setOpMode("requests")}>
                请求量
              </button>
              <button type="button" aria-pressed={opMode === "failures"} onClick={() => setOpMode("failures")}>
                5xx
              </button>
              <button type="button" aria-pressed={opMode === "bytes"} onClick={() => setOpMode("bytes")}>
                流量
              </button>
            </>
          )}
        </div>
      </header>
      {!sorted.length ? (
        <div className={styles.empty}>
          该范围内暂无{security ? (secMode === "risks" ? "待处置风险" : "敏感数据访问") : opMode === "failures" ? " 5xx 响应" : "访问记录"}
        </div>
      ) : (
        <div className="mt-3 flex flex-1 flex-col justify-between gap-2.5">
          {sorted.map((row, idx) => {
            const val = row[metricKey];
            const pct = Math.max(2, (100 * val) / maxVal);
            const valText = metricKey === "bytes" ? formatTraffic(val) : compact(val);
            return (
              <div key={row.path} className="min-w-0 space-y-1" title={row.path}>
                <div className="flex items-center justify-between gap-2 text-xs">
                  <span className="flex min-w-0 items-center gap-2">
                    <span className="shrink-0 font-mono text-[11px] text-slate-400">{String(idx + 1).padStart(2, "0")}</span>
                    <code className="truncate font-mono text-slate-800 dark:text-slate-200">{row.path}</code>
                  </span>
                  <span className="shrink-0 font-medium tabular-nums">
                    {valText}
                    {!security && opMode === "requests" && row.failures > 0 && (
                      <span className="ml-1.5 text-[11px] text-amber-600 dark:text-amber-400">5xx {compact(row.failures)}</span>
                    )}
                    {security && secMode === "risks" && row.sensitive > 0 && (
                      <span className="ml-1.5 text-[11px] text-purple-600 dark:text-purple-400">敏感 {compact(row.sensitive)}</span>
                    )}
                  </span>
                </div>
                <div className={styles.bar}>
                  <i style={{ width: `${pct}%`, background: barColor }} />
                </div>
              </div>
            );
          })}
        </div>
      )}
    </section>
  );
}

function ScopedReport({ scope }: { scope: Scope }) {
  const [errors, inspect] = useState<ErrorWindow>();
  const [data, setData] = useState<Report>();
  const [error, fail] = useState("");
  const [field, setField] = useState<TrendField>("requests");

  useEffect(() => {
    const controller = new AbortController();
    apiFetch<Report>(url + "?" + new URLSearchParams(scope), { signal: controller.signal })
      .then(setData)
      .catch(e => {
        if (!controller.signal.aborted) fail(e.message);
      });
    return () => controller.abort();
  }, [scope]);

  if (!data) {
    return (
      <div role="status" className="flex h-56 items-center justify-center rounded-xl border border-slate-200 bg-white text-xs text-slate-500 dark:border-slate-800 dark:bg-slate-900 dark:text-slate-400">
        {error || "正在统计业务看板数据…"}
      </div>
    );
  }

  const { total: t, trend, statusCodes, attacks, businessInfo } = data;
  const hoursNum = Number(scope.hours);
  const periodLabel = periods.find(p => p.value === scope.hours)?.label ?? `近 ${hoursNum} 小时`;
  const errorRate = t.known ? `${((100 * t.failures) / t.known).toFixed(2)}%` : "—";
  const sensitivePct = t.requests ? `${((100 * t.sensitive) / t.requests).toFixed(1)}%` : "—";
  const openAllErrors = () =>
    inspect({
      at: +new Date(data.at),
      minutes: hoursNum * 60,
      business: scope.business || undefined,
      label: businessInfo?.name,
      group: scope.business ? "assigned" : "api",
      expected: t.failures,
    });

  const metrics = [
    {
      icon: Activity,
      label: "API 请求量",
      value: compact(t.requests),
      color: "var(--accent)",
      note: `关联接口 ${format(data.apiCount)} 个`,
      action: () => setField("requests"),
    },
    {
      icon: CircleAlert,
      label: "5xx 错误率",
      value: errorRate,
      color: "var(--warn)",
      note: `${t.known ? `5xx ${format(t.failures)} 次` : "暂无有效状态码"} · 明细 ↗`,
      action: openAllErrors,
    },
    {
      icon: HardDrive,
      label: "响应流量",
      value: formatTraffic(t.bytes),
      color: "var(--blue)",
      note: t.requests ? `单次均 ${formatTraffic(t.bytes / t.requests)}` : "暂无流量",
      action: () => setField("bytes"),
    },
    {
      icon: Fingerprint,
      label: "敏感数据响应",
      value: compact(t.sensitive),
      color: "var(--purple)",
      note: `占总请求 ${sensitivePct}`,
      action: () => setField("sensitive"),
    },
    {
      icon: ShieldAlert,
      label: "待处置风险",
      value: compact(t.risks),
      color: "var(--bad)",
      note: `涉及接口 ${format(data.security.filter(r => r.risks > 0).length)} 个`,
      action: () => setField("failures"),
    },
    {
      icon: Siren,
      label: "攻击记录 / 事件",
      value: compact(attacks.total),
      color: attacks.impacts ? "var(--bad)" : "var(--warn)",
      note: `未结事件 ${format(data.openIncidents)} 件 · 已拦截 ${compact(attacks.blocked)}`,
      action: openAllErrors,
    },
  ];

  return (
    <>
      {errors && <ServerErrors scope={errors} close={() => inspect(undefined)} />}
      {businessInfo && (
        <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-slate-500 dark:text-slate-400">
          <span>
            重要度：<b className="text-slate-800 dark:text-slate-200">{businessInfo.importance || "一般"}</b>
          </span>
          <span>
            环境：<b className="text-slate-800 dark:text-slate-200">{businessInfo.environment || "未标注"}</b>
          </span>
          <span>
            负责人：<b className="text-slate-800 dark:text-slate-200">{businessInfo.owner || "未指定"}</b>
          </span>
          <span>
            关联资源：<b className="text-slate-800 dark:text-slate-200">{businessInfo.hostCount}</b> 台主机 ·{" "}
            <b className="text-slate-800 dark:text-slate-200">{businessInfo.monitorCount}</b> 项服务监控 ·{" "}
            <b className="text-slate-800 dark:text-slate-200">{data.apiCount}</b> 个 API
          </span>
        </div>
      )}
      <div className={styles.board}>
        <div className={styles.metrics}>
          {metrics.map(({ icon: Icon, label, value, note, color, action }) => (
            <button key={label} type="button" onClick={action}>
              <span>
                <Icon size={17} style={{ color }} />
                {label}
              </span>
              <strong>{value}</strong>
              <small>{note}</small>
            </button>
          ))}
        </div>

        <section className={styles.trend}>
          <header>
            <h2>API 趋势</h2>
            <small>{periodLabel}</small>
            <div className={styles.switches}>
              {trendSeries.map(([key, label]) => (
                <button key={key} type="button" aria-pressed={field === key} onClick={() => setField(key)}>
                  {label}
                </button>
              ))}
            </div>
          </header>
          <div className={styles.totals}>
            {trendSeries.map(([key, label, color]) => {
              const value = trend.reduce((n, p) => n + p[key], 0);
              return (
                <span key={key}>
                  <i style={{ background: color }} />
                  {label} <b>{key === "bytes" ? formatTraffic(value) : compact(value)}</b>
                </span>
              );
            })}
          </div>
          <ScopedTrend
            trend={trend}
            bucketMs={data.bucketMs}
            hours={hoursNum}
            field={field}
            onDrill={p =>
              inspect({
                at: p.at + data.bucketMs,
                minutes: Math.max(1, Math.round(data.bucketMs / 60000)),
                business: scope.business || undefined,
                label: businessInfo?.name,
                group: scope.business ? "assigned" : "api",
                expected: p.failures,
              })
            }
          />
        </section>

        <ScopedStatusChart codes={statusCodes} requests={t.requests} periodLabel={periodLabel} onErrors={openAllErrors} />
        <ScopedAttackChart attacks={attacks} bucketMs={data.bucketMs} hours={hoursNum} periodLabel={periodLabel} />

        <BarRanking rows={data.operation} />
        <BarRanking rows={data.security} security />
      </div>
      <p className="text-xs leading-5 text-slate-500 dark:text-slate-400">
        截至 {formatDateTime(data.at)} · 按 API 当前业务归属统计。5xx 占比仅统计有状态码的请求；风险按最近命中时间统计，涉及敏感数据不代表已泄露。
      </p>
    </>
  );
}
