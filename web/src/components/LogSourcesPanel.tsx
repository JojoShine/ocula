"use client";

import { useEffect, useRef, useState, type FormEvent } from "react";
import { CheckCircle2, FileSearch, FolderSearch, RefreshCw } from "lucide-react";
import { Checkbox, Input, Textarea } from "@/components/ui/Input";
import { Select } from "@/components/ui/Select";
import {
  logCollection,
  logSourcePath,
  supportsLogSources,
  type LogSourceCandidate,
  type LogSourceResult,
  type LogSourceVerification,
} from "@/lib/agent-log-sources";
import { apiFetch, type AgentNodeDTO } from "@/lib/ui-types";

type Action = "discover" | "verify";
type ProbeStatus = { status: "pending" | "expired" } | { status: "completed"; result: LogSourceResult };

const ENDPOINT = "/api/v1/agents/log-sources";
const SECONDARY_BUTTON = "inline-flex shrink-0 items-center justify-center gap-2 rounded-lg border border-slate-200 px-3 py-2 text-sm font-medium text-slate-700 hover:bg-slate-100 disabled:opacity-50 dark:border-slate-700 dark:text-slate-200 dark:hover:bg-slate-800";
const STATUS_LABEL: Record<LogSourceVerification["status"], string> = {
  verified: "验证通过",
  mixed: "文件可读，样本中有无法识别的行",
  unsupported: "文件可读，未识别出支持的访问日志格式",
  empty: "文件可读，暂无可验证的日志行",
  missing: "目标机上未找到该文件",
  not_regular: "请指定一个普通日志文件",
  unreadable: "Agent 无法读取该文件，请检查文件权限",
  invalid_path: "请输入目标机上的有效绝对路径",
};
const FORMAT_LABEL = { combined: "Nginx / Apache 访问日志", json: "JSON 访问日志", nginx: "Nginx 自定义日志", haian_dedicated: "六列访问日志" };
const COLLECTION_STATUS: Record<string, string> = {
  waiting_file: "等待日志文件", starting: "正在启动", collecting: "采集中",
  retrying: "上报失败，正在重试", gap: "无法找到续读位置，采集已暂停",
  error: "采集暂停，请查看 Agent 服务日志",
};

export function LogSourcesPanel({
  agents, loading, onRefresh,
}: {
  agents: AgentNodeDTO[];
  loading: boolean;
  onRefresh: () => void;
}) {
  const [agentId, setAgentId] = useState("");
  const [path, setPath] = useState("");
  const [candidates, setCandidates] = useState<LogSourceCandidate[] | null>(null);
  const [verification, setVerification] = useState<LogSourceVerification | null>(null);
  const [verifiedRequest, setVerifiedRequest] = useState("");
  const [dedicatedHost, setDedicatedHost] = useState("");
  const [nginxFormat, setNginxFormat] = useState("");
  const [jsonFields, setJSONFields] = useState("");
  const [startAtEnd, setStartAtEnd] = useState(true);
  const [saving, setSaving] = useState(false);
  const [pending, setPending] = useState<Action | null>(null);
  const [error, setError] = useState("");
  const request = useRef<AbortController | null>(null);

  useEffect(() => () => request.current?.abort(), []);

  const agent = agents.find((item) => item.id === agentId);
  const canVerify = !!agent?.online && supportsLogSources(agent.statsJson);
  const collectingAgent = agent?.mode === "logs";
  const activeSource = agent?.logCollection;
  const rawStats = agent?.statsJson?.logCollection;
  const stats = rawStats && typeof rawStats === "object" && "path" in rawStats && rawStats.path === activeSource?.path
    ? rawStats as { state?: string; confirmedLines?: number; skippedLines?: number }
    : null;

  useEffect(() => {
    if (!activeSource?.path) return;
    const refresh = window.setInterval(onRefresh, 8_000);
    return () => window.clearInterval(refresh);
  }, [activeSource?.path, onRefresh]);

  function invalidateVerification() {
    setVerification(null);
    setVerifiedRequest("");
    setError("");
  }

  function chooseAgent(id: string) {
    request.current?.abort();
    request.current = null;
    setAgentId(id);
    setPath("");
    setCandidates(null);
    invalidateVerification();
    setDedicatedHost("");
    setNginxFormat("");
    setJSONFields("");
    setStartAtEnd(true);
    setPending(null);
  }

  function choosePath(value: string) {
    setPath(value);
    invalidateVerification();
  }

  async function runProbe(action: Action) {
    if (!canVerify || request.current) return;
    const input = logSourcePath.safeParse(path);
    if (action === "verify" && !input.success) {
      setError("请输入目标机上的有效绝对路径");
      return;
    }

    const controller = new AbortController();
    const { signal } = controller;
    request.current = controller;
    setPending(action);
    setError("");
    if (action === "verify") {
      invalidateVerification();
      if (input.success) setPath(input.data);
    } else {
      setCandidates(null);
    }

    const timeout = window.setTimeout(() => controller.abort(), 125_000);
    const timeoutMessage = "检查超时，请确认 Agent 在线后重试";
    try {
      let source;
      if (action === "verify" && collectingAgent) {
        let fields: unknown;
        try {
          fields = jsonFields.trim() ? JSON.parse(jsonFields) : undefined;
        } catch {
          throw new Error("字段映射请输入有效的 JSON 对象");
        }
        const parsed = logCollection.safeParse({
          path: input.data, host: dedicatedHost.trim() || undefined, startAtEnd,
          nginxFormat: nginxFormat.trim() || undefined, jsonFields: fields,
        });
        if (!parsed.success) throw new Error("请检查日志来源和格式配置");
        const { path: _path, ...options } = parsed.data;
        source = options;
      }
      const { requestId } = await apiFetch<{ requestId: string }>(ENDPOINT, {
        method: "POST",
        body: JSON.stringify(action === "discover" ? { agentId, action } : { agentId, action, path: input.data, source }),
        signal,
      });
      const query = new URLSearchParams({ agentId, requestId });
      while (!signal.aborted) {
        await new Promise((resolve) => window.setTimeout(resolve, 1500));
        signal.throwIfAborted();
        const response = await apiFetch<ProbeStatus>(`${ENDPOINT}?${query}`, { signal });
        signal.throwIfAborted();
        if (response.status === "expired") throw new Error(timeoutMessage);
        if (response.status === "completed") {
          if (response.result.action === "discover") setCandidates(response.result.candidates);
          else {
            setVerification(response.result.verification);
            setVerifiedRequest(response.result.verification.status === "verified" ? requestId : "");
          }
          return;
        }
      }
    } catch (err) {
      if (request.current === controller) {
        setError(signal.aborted ? timeoutMessage : err instanceof Error ? err.message : "日志源检查失败");
      }
    } finally {
      window.clearTimeout(timeout);
      if (request.current === controller) {
        request.current = null;
        setPending(null);
      }
    }
  }

  async function changeCollection(action: "start" | "stop") {
    setSaving(true);
    setError("");
    try {
      await apiFetch(ENDPOINT, {
        method: "PATCH",
        body: JSON.stringify(action === "start" ? { agentId, action, requestId: verifiedRequest } : { agentId, action }),
      });
      onRefresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : "更新日志源失败");
    } finally {
      setSaving(false);
    }
  }

  function verify(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    void runProbe("verify");
  }

  return (
    <section className="min-w-0 space-y-5 rounded-xl border border-slate-200 bg-white p-4 shadow-sm dark:border-slate-800 dark:bg-slate-900">
      <div className="flex items-center gap-2">
        <FolderSearch aria-hidden="true" className="h-4 w-4 text-cyan-600 dark:text-cyan-400" />
        <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">访问日志源</h3>
      </div>
      <div className="max-w-xl space-y-2">
        <div className="text-sm font-medium text-slate-700 dark:text-slate-200">目标 Agent</div>
        <div className="flex items-center gap-2">
          <Select
            value={agentId}
            disabled={saving}
            onChange={chooseAgent}
            options={agents.map((item) => ({
              value: item.id,
              label: `${item.name}（${item.online ? "在线" : "离线"}）`,
            }))}
            placeholder={loading ? "加载 Agent…" : "选择采集 Agent"}
            ariaLabel="目标 Agent"
            className="min-w-0 flex-1"
          />
          <button type="button" className={SECONDARY_BUTTON} disabled={loading} onClick={onRefresh}>
            <RefreshCw aria-hidden="true" className="h-4 w-4" />刷新
          </button>
        </div>
        {agent && !canVerify && (
          <p className="text-sm text-amber-700 dark:text-amber-300">
            {agent.online ? "此 Agent 版本尚不支持日志源检查，请更新 Agent。" : "Agent 当前离线，上线后可检查日志源。"}
          </p>
        )}
      </div>

      {collectingAgent && activeSource && (
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg bg-slate-50 p-3 text-sm dark:bg-slate-800/50">
          <div className="min-w-0 space-y-1">
            <p className="font-medium text-slate-900 dark:text-slate-100">
              {agent.online ? COLLECTION_STATUS[stats?.state ?? ""] ?? "等待 Agent 接收配置" : "Agent 离线"}
            </p>
            <p className="break-all font-mono text-slate-700 dark:text-slate-200">{activeSource.path}</p>
            {typeof stats?.confirmedLines === "number" && <p className="text-slate-500 dark:text-slate-400">
              本次运行已确认 {stats.confirmedLines} 行 · 无法解析 {stats.skippedLines ?? 0} 行
            </p>}
          </div>
          <button type="button" disabled={saving || !!pending} className={SECONDARY_BUTTON}
            onClick={() => void changeCollection("stop")}>停止采集</button>
        </div>
      )}

      <div className="grid gap-5 border-t border-slate-200 pt-4 lg:grid-cols-2 dark:border-slate-800">
        <div className="min-w-0 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h4 className="text-sm font-medium text-slate-900 dark:text-slate-100">自动发现</h4>
              <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">检查 Nginx 配置与常见的访问日志位置。</p>
            </div>
            <button type="button" className={SECONDARY_BUTTON} disabled={!canVerify || !!pending || saving}
              onClick={() => void runProbe("discover")}>发现日志</button>
          </div>
          {candidates?.length === 0 && <p className="text-sm text-slate-500 dark:text-slate-400">未找到候选日志，可以手动填写路径。</p>}
          {!!candidates?.length && (
            <ul className="max-h-64 space-y-1 overflow-auto" aria-label="候选日志">
              {candidates.map((candidate) => (
                <li key={candidate.path}>
                  <button type="button" aria-pressed={path === candidate.path} disabled={!!pending}
                    onClick={() => choosePath(candidate.path)}
                    className="block w-full break-all rounded-lg border border-slate-200 px-3 py-2 text-left text-sm hover:bg-slate-50 aria-pressed:border-cyan-500 aria-pressed:bg-cyan-50 disabled:opacity-60 dark:border-slate-700 dark:hover:bg-slate-800 dark:aria-pressed:border-cyan-500 dark:aria-pressed:bg-cyan-950/40">
                    <span className="font-mono text-slate-800 dark:text-slate-100">{candidate.path}</span>
                    <span className="mt-1 block text-xs text-slate-500 dark:text-slate-400">
                      {candidate.source === "nginx_config" ? "Nginx 配置" : "常见路径"}
                    </span>
                  </button>
                </li>
              ))}
            </ul>
          )}
        </div>

        <form onSubmit={verify} className="min-w-0 space-y-2">
          <label htmlFor="log-source-path" className="text-sm font-medium text-slate-900 dark:text-slate-100">日志文件路径</label>
          <p className="text-sm text-slate-500 dark:text-slate-400">选择一个候选日志，或填写目标机上的绝对路径。</p>
          <Input id="log-source-path" value={path} disabled={!canVerify || !!pending || saving}
            onChange={(event) => choosePath(event.target.value)}
            maxLength={4096} autoComplete="off" spellCheck={false} placeholder="/var/log/nginx/access.log" className="font-mono" />
          {collectingAgent && (
            <fieldset disabled={!canVerify || !!pending || saving} className="space-y-2">
              <label className="flex items-center gap-2 text-sm text-slate-700 dark:text-slate-200">
                <Checkbox checked={startAtEnd} onChange={(event) => {
                  setStartAtEnd(event.target.checked);
                  invalidateVerification();
                }} />
                首次接入只采集新增日志
              </label>
              <details className="space-y-2 text-sm text-slate-600 dark:text-slate-300">
                <summary className="cursor-pointer">域名与日志格式</summary>
                <label className="block space-y-1">
                  <span>专用日志的固定域名（选填）</span>
                  <Input value={dedicatedHost} maxLength={255} placeholder="app.example.com:80"
                    onChange={(event) => { setDedicatedHost(event.target.value); invalidateVerification(); }} />
                </label>
                <label className="block space-y-1">
                  <span>Nginx 日志模板（选填）</span>
                  <Input value={nginxFormat} maxLength={2048} placeholder="$time_iso8601 $request_method $uri $status"
                    onChange={(event) => { setNginxFormat(event.target.value); invalidateVerification(); }} />
                </label>
                <label className="block space-y-1">
                  <span>JSON 字段映射（选填）</span>
                  <Textarea value={jsonFields} rows={2} maxLength={1000}
                    placeholder={'{"timestamp":"ts","method":"verb","path":"route","status":"code"}'}
                    onChange={(event) => { setJSONFields(event.target.value); invalidateVerification(); }} />
                </label>
              </details>
            </fieldset>
          )}
          <button type="submit" disabled={!canVerify || !!pending || saving || !path.trim()}
            className="inline-flex items-center gap-2 rounded-lg bg-cyan-600 px-3 py-2 text-sm font-medium text-white hover:bg-cyan-500 disabled:opacity-50">
            <FileSearch aria-hidden="true" className="h-4 w-4" />验证日志源
          </button>
        </form>
      </div>

      {pending && <p role="status" className="text-sm text-cyan-700 dark:text-cyan-300">
        等待 Agent 下次心跳并{pending === "discover" ? "发现日志" : "验证文件"}…
      </p>}
      {error && <p role="alert" className="text-sm text-rose-700 dark:text-rose-300">{error}</p>}
      {verification && (
        <div role="status" className="space-y-2 rounded-lg border border-slate-200 bg-slate-50 p-3 text-sm dark:border-slate-700 dark:bg-slate-800/50">
          <p className="flex items-center gap-2 font-medium text-slate-900 dark:text-slate-100">
            {verification.status === "verified" && <CheckCircle2 aria-hidden="true" className="h-4 w-4 text-emerald-600 dark:text-emerald-400" />}
            {STATUS_LABEL[verification.status]}
          </p>
          <p className="break-all font-mono text-slate-700 dark:text-slate-200">{path}</p>
          <div className="flex flex-wrap gap-x-5 gap-y-1 text-slate-600 dark:text-slate-300">
            {verification.format && <span>格式 {FORMAT_LABEL[verification.format]}</span>}
            {verification.sampledLines > 0 && <span>识别 {verification.matchedLines} / {verification.sampledLines} 行</span>}
            {verification.modifiedAt && <span>最近修改 {new Date(verification.modifiedAt).toLocaleString("zh-CN")}</span>}
          </div>
          {collectingAgent && verifiedRequest && (
            <button type="button" disabled={!canVerify || saving || !!pending}
              className="rounded-lg bg-cyan-600 px-3 py-2 text-sm font-medium text-white hover:bg-cyan-500 disabled:opacity-50"
              onClick={() => void changeCollection("start")}>{activeSource ? "应用日志源" : "开始采集"}</button>
          )}
        </div>
      )}
    </section>
  );
}
