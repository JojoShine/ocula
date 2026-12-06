"use client";

import { useCallback, useEffect, useMemo, useState, type FormEvent } from "react";
import { AlertTriangle, Eye, RefreshCw, RotateCcw, ShieldCheck } from "lucide-react";
import { Input } from "@/components/ui/Input";
import { Pagination } from "@/components/ui/Pagination";
import { Select, type SelectOption } from "@/components/ui/Select";
import { TermTooltip } from "@/components/ui/TermTooltip";
import {
  apiFetch, formatDateTime, formatRelativeTime, SEVERITY_BADGE_CLASS, SEVERITY_LABEL,
  type AssetItemDTO, type AssetsListResponse, type Severity,
} from "@/lib/ui-types";

type RuleMode = "enforce" | "observe";
type WhitelistScope = "global" | "asset" | "endpoint" | "rule";
type WhitelistTtlValue = "7" | "30" | "90" | "permanent";

interface RuleItem {
  id: string; code: string; name: string; category: string; severity: string;
  enabled: boolean; isBuiltin: boolean; inTheWild?: boolean; factsCount?: number;
  ruleVersion?: string; mode?: RuleMode | string; localOverrideJson?: Record<string, unknown> | null;
}

interface WhitelistItem {
  id: string; scope: string; assetId?: string | null; endpointId?: string | null;
  ruleCode: string | null; jsonPath: string | null; reason: string;
  expiresAt: string | null; hitCount: number; lastHitAt: string | null;
  status: string; driftReason: string | null; createdAt: string;
  effectiveStatus: string; isExpired: boolean; isExpiringSoon: boolean;
  isZombie: boolean; remainingDays: number | null;
  asset?: { id: string; host: string; serviceName: string | null } | null;
  endpoint?: { id: string; method: string; normalizedPath: string } | null;
}

const CARD_CLS = "rounded-xl border border-slate-200 bg-white p-4 shadow-sm dark:border-slate-800 dark:bg-slate-900";

const RULE_SEVERITY_OPTIONS: SelectOption<Severity>[] = [
  { value: "critical", label: "严重 (critical)" },
  { value: "high", label: "高危 (high)" },
  { value: "medium", label: "中危 (medium)" },
  { value: "low", label: "低危 (low)" },
];

const RULE_MODE_OPTIONS: SelectOption<RuleMode>[] = [
  { value: "observe", label: "观察模式（推荐新规则试跑）" },
  { value: "enforce", label: "正式告警 (enforce)" },
];

const WHITELIST_SCOPE_OPTIONS: SelectOption<WhitelistScope>[] = [
  { value: "rule", label: "按规则 (rule)" },
  { value: "global", label: "全局 (global)" },
  { value: "asset", label: "按资产 (asset)" },
  { value: "endpoint", label: "按接口 (endpoint)" },
];

const WHITELIST_TTL_OPTIONS: SelectOption<WhitelistTtlValue>[] = [
  { value: "7", label: "7 天" },
  { value: "30", label: "30 天（推荐）" },
  { value: "90", label: "90 天" },
  { value: "permanent", label: "长期" },
];

function hasOverride(val: unknown): boolean {
  return val !== null && typeof val === "object" && !Array.isArray(val) && Object.keys(val as Record<string, unknown>).length > 0;
}

function formatVersion(v?: string): string {
  const raw = (v ?? "").trim() || "2026.12.1";
  return raw.startsWith("v") ? raw : `v${raw}`;
}

export function RulesWhitelistsPanel() {
  const [rules, setRules] = useState<RuleItem[]>([]);
  const [whitelists, setWhitelists] = useState<WhitelistItem[]>([]);
  const [assets, setAssets] = useState<AssetItemDTO[]>([]);
  const [loading, setLoading] = useState(false);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [rulePage, setRulePage] = useState(1);
  const [rulePageSize, setRulePageSize] = useState(10);
  const [wlPage, setWlPage] = useState(1);
  const [wlPageSize, setWlPageSize] = useState(10);

  const [ruleForm, setRuleForm] = useState({
    code: "", name: "", severity: "high" as Severity, mode: "observe" as RuleMode,
    description: "", remediation: "",
  });
  const [wlForm, setWlForm] = useState({
    scope: "rule" as WhitelistScope, assetId: "", endpointId: "",
    ruleCode: "", jsonPath: "", reason: "", ttl: "30" as WhitelistTtlValue,
  });

  const loadAll = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [rRes, wRes, aRes] = await Promise.all([
        apiFetch<{ rules: RuleItem[] }>("/api/v1/rules"),
        apiFetch<{ whitelists: WhitelistItem[] }>("/api/v1/whitelists"),
        apiFetch<AssetsListResponse>("/api/v1/assets").catch(() => ({ assets: [], total: 0 })),
      ]);
      setRules(rRes.rules ?? []);
      setWhitelists(wRes.whitelists ?? []);
      setAssets(aRes.assets ?? []);
    } catch (e) {
      setError(e instanceof Error ? e.message : "加载规则与白名单失败");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  const assetOptions: SelectOption<string>[] = assets.map((a) => ({
    value: a.id, label: a.serviceName ? `${a.host} (${a.serviceName})` : a.host,
  }));
  const endpointOptions: SelectOption<string>[] = assets.flatMap((a) =>
    a.endpoints.map((ep) => ({ value: ep.id, label: `${ep.method} ${a.host}${ep.normalizedPath}` }))
  );

  async function patchRule(rule: RuleItem, payload: Record<string, unknown>, errMsg: string) {
    setBusyId(rule.id);
    setError(null);
    try {
      const res = await apiFetch<{ ok: boolean; rule: RuleItem }>(`/api/v1/rules/${rule.id}`, {
        method: "PATCH", body: JSON.stringify(payload),
      });
      setRules((prev) => prev.map((r) => (r.id === rule.id ? { ...r, ...res.rule, factsCount: r.factsCount } : r)));
    } catch (err) {
      setError(err instanceof Error ? err.message : errMsg);
    } finally {
      setBusyId(null);
    }
  }

  async function handleCreateRule(e: FormEvent) {
    e.preventDefault();
    if (!ruleForm.code.trim() || !ruleForm.name.trim() || !ruleForm.description.trim() || !ruleForm.remediation.trim()) return;
    setError(null);
    try {
      await apiFetch("/api/v1/rules", { method: "POST", body: JSON.stringify(ruleForm) });
      setRuleForm({ code: "", name: "", severity: "high", mode: "observe", description: "", remediation: "" });
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : "新建规则失败");
    }
  }

  async function handleCreateWhitelist(e: FormEvent) {
    e.preventDefault();
    if (!wlForm.reason.trim()) return;
    setError(null);
    try {
      const payload = {
        scope: wlForm.scope,
        assetId: wlForm.scope === "asset" ? wlForm.assetId || null : null,
        endpointId: wlForm.scope === "endpoint" ? wlForm.endpointId || null : null,
        ruleCode: wlForm.ruleCode.trim() || null,
        jsonPath: wlForm.jsonPath.trim() || null,
        reason: wlForm.reason.trim(),
        ttlDays: wlForm.ttl === "permanent" ? null : Number(wlForm.ttl),
      };
      const res = await apiFetch<{ ok: boolean; whitelist: WhitelistItem }>("/api/v1/whitelists", {
        method: "POST", body: JSON.stringify(payload),
      });
      setWhitelists((prev) => [res.whitelist, ...prev]);
      setWlPage(1);
      setWlForm({ scope: "rule", assetId: "", endpointId: "", ruleCode: "", jsonPath: "", reason: "", ttl: "30" });
    } catch (err) {
      setError(err instanceof Error ? err.message : "新建白名单失败");
    }
  }

  async function patchWhitelist(id: string, payload: Record<string, unknown>, errMsg: string) {
    setBusyId(id);
    setError(null);
    try {
      const res = await apiFetch<{ ok: boolean; whitelist: WhitelistItem }>(`/api/v1/whitelists/${id}`, {
        method: "PATCH", body: JSON.stringify(payload),
      });
      setWhitelists((prev) => prev.map((w) => (w.id === id ? res.whitelist : w)));
    } catch (err) {
      setError(err instanceof Error ? err.message : errMsg);
    } finally {
      setBusyId(null);
    }
  }

  async function handleDeleteWhitelist(id: string) {
    setBusyId(id);
    setError(null);
    try {
      await apiFetch(`/api/v1/whitelists/${id}`, { method: "DELETE" });
      setWhitelists((prev) => prev.filter((w) => w.id !== id));
    } catch (err) {
      setError(err instanceof Error ? err.message : "删除白名单失败");
    } finally {
      setBusyId(null);
    }
  }

  const ruleTotalPages = Math.max(1, Math.ceil(rules.length / rulePageSize));
  const safeRulePage = Math.min(Math.max(1, rulePage), ruleTotalPages);
  const pagedRules = useMemo(() => {
    const start = (safeRulePage - 1) * rulePageSize;
    return rules.slice(start, start + rulePageSize);
  }, [rules, safeRulePage, rulePageSize]);

  const wlTotalPages = Math.max(1, Math.ceil(whitelists.length / wlPageSize));
  const safeWlPage = Math.min(Math.max(1, wlPage), wlTotalPages);
  const pagedWhitelists = useMemo(() => {
    const start = (safeWlPage - 1) * wlPageSize;
    return whitelists.slice(start, start + wlPageSize);
  }, [whitelists, safeWlPage, wlPageSize]);

  return (
    <div className="space-y-4">
      {error && (
        <div className="flex items-center gap-2 rounded-lg border border-rose-300 bg-rose-50 px-3.5 py-2 text-sm text-rose-700 dark:border-rose-800 dark:bg-rose-950/60 dark:text-rose-300">
          <AlertTriangle className="h-4 w-4 shrink-0" />
          <span>{error}</span>
        </div>
      )}

      {/* 1. 新建自定义规则 */}
      <form onSubmit={handleCreateRule} className={`${CARD_CLS} space-y-3`}>
        <div className="flex items-center justify-between gap-2">
          <h3 className="inline-flex items-center text-sm font-semibold text-slate-900 dark:text-slate-100">
            <span>新建自定义规则</span>
            <TermTooltip
              title="规则模式（观察 / 正式告警）"
              summary="观察模式 (observe) 下命中的风险事实标记为「观察中」，不计入活跃告警；验证无误报后可一键切至正式告警 (enforce)。"
              why="新规则试跑时先开观察模式可防止线上告警风暴。"
            />
          </h3>
          <button type="button" onClick={() => void loadAll()} disabled={loading} className="inline-flex items-center gap-1 rounded-md border border-slate-200 px-2.5 py-1 text-xs font-medium text-slate-600 hover:bg-slate-50 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800">
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />刷新
          </button>
        </div>
        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
          <Input size="md" value={ruleForm.code} onChange={(e) => setRuleForm({ ...ruleForm, code: e.target.value })} placeholder="规则编号（如 CUSTOM_PII_01）" required />
          <Input size="md" value={ruleForm.name} onChange={(e) => setRuleForm({ ...ruleForm, name: e.target.value })} placeholder="规则名称" required />
          <Select<Severity> size="md" ariaLabel="规则严重度" value={ruleForm.severity} onChange={(v) => setRuleForm({ ...ruleForm, severity: v })} options={RULE_SEVERITY_OPTIONS} className="w-full" />
          <Select<RuleMode> size="md" ariaLabel="规则运行模式" value={ruleForm.mode} onChange={(v) => setRuleForm({ ...ruleForm, mode: v })} options={RULE_MODE_OPTIONS} className="w-full" />
        </div>
        <div className="grid gap-3 sm:grid-cols-2">
          <Input size="md" value={ruleForm.description} onChange={(e) => setRuleForm({ ...ruleForm, description: e.target.value })} placeholder="风险描述" required />
          <Input size="md" value={ruleForm.remediation} onChange={(e) => setRuleForm({ ...ruleForm, remediation: e.target.value })} placeholder="修复建议" required />
        </div>
        <button type="submit" className="h-9 rounded-lg bg-cyan-600 px-4 text-sm font-medium text-white transition-colors hover:bg-cyan-500 active:bg-cyan-700 dark:bg-cyan-600 dark:text-white dark:hover:bg-cyan-500">添加规则</button>
      </form>

      {/* 2. 检测规则治理列表 */}
      <div className={CARD_CLS}>
        <h3 className="mb-3 flex flex-wrap items-center gap-2 text-sm font-semibold text-slate-900 dark:text-slate-100">
          <span>检测规则库（{rules.length}）</span>
          <span className="inline-flex items-center text-xs font-normal text-slate-500 dark:text-slate-400">
            含在野利用情报与版本/观察模式治理<TermTooltip termKey="in_the_wild" />
          </span>
        </h3>
        <div className="overflow-x-auto">
        <table className="w-full text-left text-sm">
          <thead className="border-b border-slate-200 text-xs text-slate-500 dark:border-slate-800 dark:text-slate-400">
            <tr>
              <th className="py-2 pr-3">编号 / 名称 / 版本</th>
              <th className="py-2 pr-3">级别</th>
              <th className="py-2 pr-3">分类</th>
              <th className="py-2 pr-3">命中</th>
              <th className="py-2 text-right">治理操作</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
            {pagedRules.map((r) => {
              const mode: RuleMode = r.mode === "observe" ? "observe" : "enforce";
              const overridden = hasOverride(r.localOverrideJson);
              const isBusy = busyId === r.id;
              return (
                <tr key={r.id} className="text-slate-800 dark:text-slate-200">
                  <td className="py-2.5 pr-3">
                    <div className="flex flex-wrap items-center gap-1.5 font-medium">
                      <span>{r.name}</span>
                      <span className="rounded border border-slate-200 bg-slate-100 px-1.5 py-0.5 font-mono text-[10px] font-medium text-slate-700 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-300">
                        {formatVersion(r.ruleVersion)}
                      </span>
                      {r.inTheWild && (
                        <span className="inline-flex items-center">
                          <span className="rounded border border-rose-300 bg-rose-50 px-1.5 py-0.5 text-[10px] font-semibold text-rose-700 dark:border-rose-800 dark:bg-rose-950/60 dark:text-rose-300">在野利用</span>
                          <TermTooltip termKey="in_the_wild" iconSize={12} />
                        </span>
                      )}
                      {overridden && (
                        <span className="rounded border border-amber-300/80 bg-amber-50 px-1.5 py-0.5 text-[10px] font-medium text-amber-800 dark:border-amber-800/80 dark:bg-amber-950/40 dark:text-amber-300">
                          已本地覆盖
                        </span>
                      )}
                    </div>
                    <div className="mt-0.5 font-mono text-xs text-slate-500 dark:text-slate-400">
                      {r.code} {r.isBuiltin ? "· 内置" : "· 自定义"}
                    </div>
                  </td>
                  <td className="py-2.5 pr-3">
                    <span className={`rounded border px-2 py-0.5 text-xs ${SEVERITY_BADGE_CLASS[r.severity] ?? SEVERITY_BADGE_CLASS.low}`}>
                      {SEVERITY_LABEL[r.severity] ?? r.severity}
                    </span>
                  </td>
                  <td className="py-2.5 pr-3 text-xs text-slate-600 dark:text-slate-400">{r.category}</td>
                  <td className="py-2.5 pr-3 text-xs tabular-nums">{r.factsCount ?? 0}</td>
                  <td className="py-2.5 text-right">
                    <div className="inline-flex flex-wrap items-center justify-end gap-1.5">
                      {overridden && r.isBuiltin && (
                        <button type="button" disabled={isBusy} onClick={() => void patchRule(r, { resetToBaseline: true }, "恢复基线失败")}
                          className="inline-flex items-center gap-1 rounded-md border border-amber-300 bg-amber-50 px-2 py-1 text-xs font-medium text-amber-800 hover:bg-amber-100 disabled:opacity-50 dark:border-amber-800 dark:bg-amber-950/50 dark:text-amber-300 dark:hover:bg-amber-900/50">
                          <RotateCcw className="h-3 w-3" />恢复基线
                        </button>
                      )}
                      <button type="button" disabled={isBusy} onClick={() => void patchRule(r, { mode: mode === "observe" ? "enforce" : "observe" }, "切换规则模式失败")}
                        title="点击一键切换正式告警与观察模式"
                        className={`inline-flex items-center gap-1 rounded-md border px-2.5 py-1 text-xs font-medium transition-colors disabled:opacity-50 ${
                          mode === "observe"
                            ? "border-violet-300 bg-violet-50 text-violet-800 hover:bg-violet-100 dark:border-violet-800 dark:bg-violet-950/60 dark:text-violet-300 dark:hover:bg-violet-900/60"
                            : "border-cyan-300 bg-cyan-50 text-cyan-800 hover:bg-cyan-100 dark:border-cyan-800 dark:bg-cyan-950/60 dark:text-cyan-300 dark:hover:bg-cyan-900/60"
                        }`}>
                        {mode === "observe" ? <Eye className="h-3 w-3" /> : <ShieldCheck className="h-3 w-3" />}
                        {mode === "observe" ? "观察模式(observe)" : "正式告警(enforce)"}
                      </button>
                      <button type="button" disabled={isBusy} onClick={() => void patchRule(r, { enabled: !r.enabled }, "更新规则状态失败")}
                        className={`rounded-md px-2.5 py-1 text-xs font-medium disabled:opacity-50 ${r.enabled ? "bg-emerald-100 text-emerald-800 hover:bg-emerald-200 dark:bg-emerald-950/60 dark:text-emerald-300" : "bg-slate-200 text-slate-700 hover:bg-slate-300 dark:bg-slate-800 dark:text-slate-400"}`}>
                        {r.enabled ? "已启用" : "已禁用"}
                      </button>
                    </div>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
        </div>
        <Pagination
          page={safeRulePage}
          pageSize={rulePageSize}
          total={rules.length}
          totalPages={ruleTotalPages}
          pageSizeOptions={[10, 20, 50]}
          onPageChange={setRulePage}
          onPageSizeChange={(n) => {
            setRulePageSize(n);
            setRulePage(1);
          }}
          className="mt-3 border-t border-slate-200 pt-3 dark:border-slate-800"
        />
      </div>

      {/* 3. 新建白名单 */}
      <form onSubmit={handleCreateWhitelist} className={`${CARD_CLS} space-y-3`}>
        <h3 className="flex items-center text-sm font-semibold text-slate-900 dark:text-slate-100">
          <span>新建白名单规则（TTL 生命周期治理）</span>
          <TermTooltip termKey="whitelist" />
        </h3>
        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
          <Select<WhitelistScope> size="md" ariaLabel="白名单作用域" value={wlForm.scope} onChange={(v) => setWlForm({ ...wlForm, scope: v, assetId: "", endpointId: "" })} options={WHITELIST_SCOPE_OPTIONS} className="w-full" />
          {wlForm.scope === "asset" ? (
            <Select<string> size="md" ariaLabel="目标资产" value={wlForm.assetId} onChange={(v) => setWlForm({ ...wlForm, assetId: v })} options={assetOptions} placeholder={assetOptions.length ? "选择目标资产" : "暂无资产"} className="w-full" />
          ) : wlForm.scope === "endpoint" ? (
            <Select<string> size="md" ariaLabel="目标接口" value={wlForm.endpointId} onChange={(v) => setWlForm({ ...wlForm, endpointId: v })} options={endpointOptions} placeholder={endpointOptions.length ? "选择目标接口" : "暂无接口"} className="w-full" />
          ) : (
            <Input size="md" value={wlForm.ruleCode} onChange={(e) => setWlForm({ ...wlForm, ruleCode: e.target.value })} placeholder={wlForm.scope === "rule" ? "规则编号（必填，如 PII_PHONE）" : "规则编号（可选）"} required={wlForm.scope === "rule"} />
          )}
          <Input size="md" value={wlForm.jsonPath} onChange={(e) => setWlForm({ ...wlForm, jsonPath: e.target.value })} placeholder="JSONPath（可选，如 $.data.phone）" />
          <Select<WhitelistTtlValue> size="md" ariaLabel="白名单有效期" value={wlForm.ttl} onChange={(v) => setWlForm({ ...wlForm, ttl: v })} options={WHITELIST_TTL_OPTIONS} className="w-full" />
        </div>
        <div className="flex flex-wrap items-center gap-3">
          {(wlForm.scope === "asset" || wlForm.scope === "endpoint") && (
            <Input size="md" containerClassName="w-full sm:w-56" value={wlForm.ruleCode} onChange={(e) => setWlForm({ ...wlForm, ruleCode: e.target.value })} placeholder="限定规则编号（可选）" />
          )}
          <Input size="md" containerClassName="min-w-[220px] flex-1" value={wlForm.reason} onChange={(e) => setWlForm({ ...wlForm, reason: e.target.value })} placeholder="加白原因（必填，如测试环境脱敏字段）" required />
          <button type="submit" className="h-9 rounded-lg bg-cyan-600 px-4 text-sm font-medium text-white transition-colors hover:bg-cyan-500 active:bg-cyan-700 dark:bg-cyan-600 dark:text-white dark:hover:bg-cyan-500">添加白名单</button>
        </div>
      </form>

      {/* 4. 白名单生命周期治理列表 */}
      <div className={CARD_CLS}>
        <h3 className="mb-3 flex items-center text-sm font-semibold text-slate-900 dark:text-slate-100">
          <span>采集白名单（{whitelists.length}）</span>
          <TermTooltip
            title="白名单生命周期与漂移熔断"
            summary="白名单默认设 TTL 到期时间，并记录基线特征；若敏感级别升级、出现新 L3/L4 字段或批量命中激增将自动漂移失效 (drifted)。"
            why="防止临时加白长期失控或接口变更后掩盖真实数据泄露。"
          />
        </h3>
        <div className="overflow-x-auto">
        <table className="w-full text-left text-sm">
          <thead className="border-b border-slate-200 text-xs text-slate-500 dark:border-slate-800 dark:text-slate-400">
            <tr>
              <th className="py-2 pr-3">作用域 / 目标</th>
              <th className="py-2 pr-3">健康状态</th>
              <th className="py-2 pr-3">命中 / 有效期</th>
              <th className="py-2 pr-3">原因</th>
              <th className="py-2 text-right">快捷操作</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
            {whitelists.length === 0 ? (
              <tr><td colSpan={5} className="py-5 text-center text-slate-500 dark:text-slate-400">暂无白名单规则</td></tr>
            ) : pagedWhitelists.map((w) => {
              const eff = w.effectiveStatus || w.status;
              const isDrifted = eff === "drifted";
              const isExpired = eff === "expired" || w.isExpired;
              const isDisabled = eff === "disabled";
              const needsRenew = isDrifted || isExpired || w.isExpiringSoon;
              const isBusy = busyId === w.id;
              return (
                <tr key={w.id} className="text-slate-800 dark:text-slate-200">
                  <td className="py-2.5 pr-3">
                    <div className="flex items-center gap-1.5 font-mono text-xs">
                      <span className="rounded bg-slate-100 px-1.5 py-0.5 uppercase text-slate-700 dark:bg-slate-800 dark:text-slate-300">{w.scope}</span>
                      <span className="truncate font-medium">
                        {w.endpoint ? `${w.endpoint.method} ${w.endpoint.normalizedPath}` : w.asset ? w.asset.host : w.ruleCode ?? w.jsonPath ?? "全局"}
                      </span>
                    </div>
                    {(w.ruleCode || w.jsonPath) && (
                      <div className="mt-0.5 font-mono text-[11px] text-slate-500 dark:text-slate-400">
                        {[w.ruleCode && `规则:${w.ruleCode}`, w.jsonPath && `路径:${w.jsonPath}`].filter(Boolean).join(" · ")}
                      </div>
                    )}
                  </td>
                  <td className="py-2.5 pr-3">
                    <div className="flex flex-wrap items-center gap-1">
                      {isDrifted ? (
                        <span className="rounded border border-rose-300 bg-rose-100 px-1.5 py-0.5 text-[11px] font-semibold text-rose-800 dark:border-rose-800 dark:bg-rose-950/70 dark:text-rose-300">已漂移失效 (drifted)</span>
                      ) : isExpired ? (
                        <span className="rounded border border-orange-300 bg-orange-100 px-1.5 py-0.5 text-[11px] font-semibold text-orange-800 dark:border-orange-800 dark:bg-orange-950/70 dark:text-orange-300">已过期 (expired)</span>
                      ) : isDisabled ? (
                        <span className="rounded border border-slate-300 bg-slate-100 px-1.5 py-0.5 text-[11px] font-semibold text-slate-700 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-300">已禁用 (disabled)</span>
                      ) : (
                        <span className="rounded border border-emerald-300 bg-emerald-100 px-1.5 py-0.5 text-[11px] font-semibold text-emerald-800 dark:border-emerald-800 dark:bg-emerald-950/70 dark:text-emerald-300">生效中 (active)</span>
                      )}
                      {w.isExpiringSoon && (
                        <span className="rounded border border-amber-300 bg-amber-100 px-1.5 py-0.5 text-[11px] font-semibold text-amber-800 dark:border-amber-800 dark:bg-amber-950/70 dark:text-amber-300">
                          即将到期{w.remainingDays !== null ? ` (${w.remainingDays}天)` : ""}
                        </span>
                      )}
                      {w.isZombie && (
                        <span className="rounded border border-slate-300 bg-slate-100 px-1.5 py-0.5 text-[11px] font-medium text-slate-600 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-300">
                          僵尸未命中
                        </span>
                      )}
                    </div>
                    {isDrifted && w.driftReason && (
                      <div className="mt-1 max-w-xs text-[11px] text-rose-700 dark:text-rose-300">{w.driftReason}</div>
                    )}
                  </td>
                  <td className="py-2.5 pr-3 text-xs">
                    <div className="font-medium tabular-nums text-slate-800 dark:text-slate-200">
                      命中 {w.hitCount ?? 0} 次
                      {w.lastHitAt && <span className="ml-1.5 font-normal text-slate-500 dark:text-slate-400">· {formatRelativeTime(w.lastHitAt)}</span>}
                    </div>
                    <div className="mt-0.5 text-[11px] text-slate-500 dark:text-slate-400">
                      {w.expiresAt ? `到期 ${formatDateTime(w.expiresAt)}` : "长期有效"}
                    </div>
                  </td>
                  <td className="py-2.5 pr-3 text-xs text-slate-700 dark:text-slate-300">{w.reason}</td>
                  <td className="py-2.5 text-right">
                    <div className="inline-flex flex-wrap items-center justify-end gap-1.5">
                      <button type="button" disabled={isBusy} onClick={() => void patchWhitelist(w.id, { renewDays: 30 }, "续期白名单失败")}
                        className={`rounded-md px-2.5 py-1 text-xs font-medium transition-colors disabled:opacity-50 ${
                          needsRenew
                            ? "bg-amber-600 text-white shadow-sm hover:bg-amber-700 dark:bg-amber-500 dark:text-slate-950 dark:hover:bg-amber-400"
                            : "border border-slate-300 text-slate-700 hover:bg-slate-100 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800"
                        }`}>
                        续期 30 天
                      </button>
                      <button type="button" disabled={isBusy} onClick={() => void patchWhitelist(w.id, { status: isDisabled ? "active" : "disabled" }, "切换白名单状态失败")}
                        className="rounded-md border border-slate-300 px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-100 disabled:opacity-50 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800">
                        {isDisabled ? "启用" : "停用"}
                      </button>
                      <button type="button" disabled={isBusy} onClick={() => void handleDeleteWhitelist(w.id)}
                        className="rounded-md border border-rose-300 px-2.5 py-1 text-xs text-rose-700 hover:bg-rose-50 disabled:opacity-50 dark:border-rose-800 dark:text-rose-300 dark:hover:bg-rose-950/50">
                        删除
                      </button>
                    </div>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
        </div>
        <Pagination
          compact
          page={safeWlPage}
          pageSize={wlPageSize}
          total={whitelists.length}
          totalPages={wlTotalPages}
          pageSizeOptions={[10, 20, 50]}
          onPageChange={setWlPage}
          onPageSizeChange={(n) => {
            setWlPageSize(n);
            setWlPage(1);
          }}
          className="mt-3 border-t border-slate-200 pt-3 dark:border-slate-800"
        />
      </div>
    </div>
  );
}
