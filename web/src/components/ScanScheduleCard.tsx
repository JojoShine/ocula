"use client";

import React, { useCallback, useEffect, useState } from "react";
import { CalendarClock, CheckCircle2, Loader2, Save } from "lucide-react";
import { Select, type SelectOption } from "@/components/ui/Select";
import { apiFetch, formatDateTime, type ScanProfileId, type ScanScheduleDTO } from "@/lib/ui-types";

const DEFAULT_PROFILES: ScanProfileId[] = ["exposures", "headers_cors", "tls", "api_reverify", "nuclei_cve"];
const DAY_OPTIONS: SelectOption[] = ["周日", "周一", "周二", "周三", "周四", "周五", "周六"].map((d, i) => ({
  value: String(i),
  label: `每${d}`,
}));
const HOUR_OPTIONS: SelectOption[] = Array.from({ length: 24 }, (_, h) => ({
  value: String(h),
  label: `${String(h).padStart(2, "0")} 时`,
}));
const MINUTE_OPTIONS: SelectOption[] = [0, 15, 30, 45].map((m) => ({
  value: String(m),
  label: `${String(m).padStart(2, "0")} 分`,
}));

export function ScanScheduleCard() {
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [enabled, setEnabled] = useState(false);
  const [dayOfWeek, setDayOfWeek] = useState(1);
  const [hour, setHour] = useState(3);
  const [minute, setMinute] = useState(0);
  const [profiles, setProfiles] = useState<ScanProfileId[]>(DEFAULT_PROFILES);
  const [includeAllAuthorized, setIncludeAllAuthorized] = useState(true);
  const [lastRunAt, setLastRunAt] = useState<string | null>(null);
  const [nextRunAt, setNextRunAt] = useState<string | null>(null);
  const [feedback, setFeedback] = useState<{ ok: boolean; text: string } | null>(null);

  const loadSchedule = useCallback(async () => {
    setLoading(true);
    try {
      const { schedule: s } = await apiFetch<{ schedule: ScanScheduleDTO }>("/api/v1/scans/schedule");
      setEnabled(s.enabled);
      setDayOfWeek(s.dayOfWeek);
      setHour(s.hour);
      setMinute([0, 15, 30, 45].includes(s.minute) ? s.minute : 0);
      setProfiles(s.profiles.length > 0 ? (s.profiles as ScanProfileId[]) : DEFAULT_PROFILES);
      setIncludeAllAuthorized(s.includeAllAuthorized);
      setLastRunAt(s.lastRunAt);
      setNextRunAt(s.nextRunAt);
    } catch (err) {
      setFeedback({ ok: false, text: err instanceof Error ? err.message : "加载定时配置失败" });
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadSchedule();
  }, [loadSchedule]);

  const handleSave = async () => {
    if (saving) return;
    setSaving(true);
    setFeedback(null);
    try {
      const { schedule } = await apiFetch<{ ok: boolean; schedule: ScanScheduleDTO }>(
        "/api/v1/scans/schedule",
        {
          method: "PUT",
          body: JSON.stringify({
            enabled,
            dayOfWeek,
            hour,
            minute,
            profiles: profiles.length > 0 ? profiles : DEFAULT_PROFILES,
            includeAllAuthorized,
          }),
        }
      );
      setLastRunAt(schedule.lastRunAt);
      setNextRunAt(schedule.nextRunAt);
      setFeedback({ ok: true, text: enabled ? "定时体检已保存并启用" : "定时体检配置已保存（当前已暂停）" });
    } catch (err) {
      setFeedback({ ok: false, text: err instanceof Error ? err.message : "保存定时配置失败" });
    } finally {
      setSaving(false);
    }
  };

  return (
    <section className="flex h-full flex-col justify-between rounded-xl border border-slate-200 bg-white p-4 shadow-sm dark:border-slate-800 dark:bg-slate-900">
      <div className="space-y-4">
        <div className="flex items-start justify-between gap-3">
          <div className="flex items-center gap-2">
            <CalendarClock className="h-4 w-4 text-cyan-600 dark:text-cyan-400" />
            <div>
              <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">每周定时自动体检</h3>
              <p className="text-xs text-slate-500 dark:text-slate-400">自动对全部已授权资产执行只读自查</p>
            </div>
          </div>
          <button
            type="button"
            role="switch"
            aria-checked={enabled}
            disabled={loading}
            onClick={() => setEnabled((v) => !v)}
            className={`relative inline-flex h-6 w-11 shrink-0 items-center rounded-full transition-colors disabled:opacity-50 ${
              enabled ? "bg-cyan-600 dark:bg-cyan-500" : "bg-slate-300 dark:bg-slate-700"
            }`}
          >
            <span className={`inline-block h-4 w-4 transform rounded-full bg-white shadow transition-transform ${enabled ? "translate-x-6" : "translate-x-1"}`} />
          </button>
        </div>

        <div className="grid grid-cols-3 gap-2">
          <div>
            <label className="mb-1 block text-[11px] font-medium text-slate-500 dark:text-slate-400">周期</label>
            <Select size="sm" ariaLabel="选择每周执行日" disabled={loading} value={String(dayOfWeek)} onChange={(v) => setDayOfWeek(Number(v))} options={DAY_OPTIONS} />
          </div>
          <div>
            <label className="mb-1 block text-[11px] font-medium text-slate-500 dark:text-slate-400">小时</label>
            <Select size="sm" ariaLabel="选择执行小时" disabled={loading} value={String(hour)} onChange={(v) => setHour(Number(v))} options={HOUR_OPTIONS} />
          </div>
          <div>
            <label className="mb-1 block text-[11px] font-medium text-slate-500 dark:text-slate-400">分钟</label>
            <Select size="sm" ariaLabel="选择执行分钟" disabled={loading} value={String(minute)} onChange={(v) => setMinute(Number(v))} options={MINUTE_OPTIONS} />
          </div>
        </div>

        <div className="grid grid-cols-2 gap-2 rounded-lg border border-slate-200 bg-slate-50 p-2.5 text-xs dark:border-slate-800 dark:bg-slate-950/60">
          <div>
            <div className="text-[11px] text-slate-500 dark:text-slate-400">上次执行</div>
            <div className="mt-0.5 font-medium tabular-nums text-slate-800 dark:text-slate-200">{formatDateTime(lastRunAt)}</div>
          </div>
          <div>
            <div className="text-[11px] text-slate-500 dark:text-slate-400">下次预计</div>
            <div className="mt-0.5 font-medium tabular-nums text-slate-800 dark:text-slate-200">{enabled ? formatDateTime(nextRunAt) : "已暂停"}</div>
          </div>
        </div>

        {feedback && (
          <div className={`flex items-center gap-1.5 rounded-lg border px-2.5 py-2 text-xs ${
            feedback.ok
              ? "border-emerald-300 bg-emerald-50 text-emerald-800 dark:border-emerald-800 dark:bg-emerald-950/50 dark:text-emerald-300"
              : "border-rose-300 bg-rose-50 text-rose-800 dark:border-rose-800 dark:bg-rose-950/50 dark:text-rose-300"
          }`}>
            {feedback.ok && <CheckCircle2 className="h-3.5 w-3.5 shrink-0" />}
            <span>{feedback.text}</span>
          </div>
        )}
      </div>

      <button
        type="button"
        disabled={loading || saving}
        onClick={() => void handleSave()}
        className="mt-4 inline-flex w-full items-center justify-center gap-1.5 rounded-lg bg-cyan-600 px-3 py-2 text-xs font-medium text-white transition-colors hover:bg-cyan-500 active:bg-cyan-700 disabled:opacity-50 dark:bg-cyan-600 dark:text-white dark:hover:bg-cyan-500"
      >
        {saving ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Save className="h-3.5 w-3.5" />}
        <span>{saving ? "保存中..." : "保存定时配置"}</span>
      </button>
    </section>
  );
}

export default ScanScheduleCard;
