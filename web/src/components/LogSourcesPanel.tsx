"use client";

import { useEffect, useRef, useState, type FormEvent } from "react";
import { CheckCircle2, FileSearch, FolderSearch, RefreshCw } from "lucide-react";
import { Checkbox, Input, Textarea } from "@/components/ui/Input";
import { Select } from "@/components/ui/Select";
import {
  logCollection, sourceStats, COLLECTION_STATUS,
  logSourcePath,
  supportsLogSources, supportsSmartLogs, serviceNames, sourceNames,
  type LogSourceCandidate,
  type LogSourceResult,
  type LogSourceVerification,
} from "@/lib/agent-log-sources";
import type { LogDiscoveryView } from "@/lib/log-discovery";
import { z } from "zod";
import { apiFetch, type AgentNodeDTO } from "@/lib/ui-types";

type ListedCandidate=LogSourceCandidate & Partial<LogDiscoveryView["candidates"][number]>;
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
const FORMAT_LABEL = { iis:"IIS W3C", combined: "Nginx / Apache 访问日志", json: "JSON 访问日志", nginx: "Nginx 自定义日志", haian_dedicated: "六列访问日志" };
export function LogSourcesPanel({
  agents, loading, onRefresh, initialAgent="",
}: {
  initialAgent?: string;
  agents: AgentNodeDTO[];
  loading: boolean;
  onRefresh: () => void;
}) {
  const [agentId, setAgentId] = useState(initialAgent);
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

  useEffect(()=>{
    if(agentId||loading)return;
    const active=agents.filter(a=>a.status==="active"&&(a.mode==="logs"||a.mode==="unified"));
    if(active.length===1)setAgentId(active[0].id);
  },[agents,agentId,loading]);

  const agent = agents.find((item) => item.id === agentId);
  const win=agent?.statsJson?.platform==="windows";
  const canVerify = !!agent?.online && supportsLogSources(agent.statsJson);
  const collectingAgent = agent?.mode === "logs" || agent?.mode === "unified";
  const paused = agent?.collectionPolicy?.logs===false;
  const discoveryOff = agent?.collectionPolicy?.discovery===false;
  const smart=supportsSmartLogs(agent?.statsJson);
  const [view,setView]=useState<LogDiscoveryView|null>(null);
  const [revision,setRevision]=useState(0);
  const active=agent?.logCollections??(agent?.logCollection?[agent.logCollection]:[]);
  const rawStats=agent?.statsJson;
  const statsList=z.array(sourceStats).max(8).safeParse(rawStats?.logCollections??[rawStats?.logCollection]).data??[];
  const listed:ListedCandidate[]|null=smart?view?.candidates??candidates:candidates;

  useEffect(()=>{
    if (!agentId || !smart) return;
    const controller=new AbortController();
    const {signal}=controller;
    const load=async()=>{
      try {
        const data=await apiFetch<LogDiscoveryView|null>(ENDPOINT+"?"+new URLSearchParams({agentId}),{signal});
        if (!signal.aborted) setView(data);
      } catch(err) {
        if (!signal.aborted) setError(err instanceof Error?err.message:"加载发现结果失败");
      }
    };
    void load();
    const timer=window.setInterval(load,30000);
    return ()=>{controller.abort();window.clearInterval(timer);};
  },[agentId,smart,revision,agent?.logChanges]);

  useEffect(() => {
    if (!active.length) return;
    const refresh = window.setInterval(onRefresh, 8_000);
    return () => window.clearInterval(refresh);
  }, [active.length, onRefresh]);

  function invalidateVerification() {
    setVerification(null);
    setVerifiedRequest("");
    setError("");
  }

  function chooseAgent(id: string) {
    request.current?.abort();
    request.current = null;
    setAgentId(id);
    setView(null);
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
      invalidateVerification();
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
          if (response.result.action === "discover") {
            setCandidates(response.result.candidates);
            setRevision(n=>n+1);
            onRefresh();
          }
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

  async function changeCollection(action: "start" | "stop" | "add" | "remove" | "ack", file?:string) {
    setSaving(true);
    setError("");
    try {
      await apiFetch(ENDPOINT, {
        method: "PATCH",
        body: JSON.stringify({agentId,action,path:file,at:action==="ack"?view?.at:undefined,
          requestId:action==="start" || action==="add"?verifiedRequest:undefined}),
      });
      if (action==="ack") setRevision(n=>n+1);
      else invalidateVerification();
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
      <p className="text-sm leading-6 text-slate-500 dark:text-slate-400">访问日志可补充端口采集未覆盖的入口、路径和响应状态。查看请求体或响应体需要单独配置 HTTP 端口和报文采集授权。</p>
      <div className="max-w-xl space-y-2">
        <div className="text-sm font-medium text-slate-700 dark:text-slate-200">目标 Agent</div>
        <div className="flex items-center gap-2">
          <Select
            value={agentId}
            disabled={saving}
            onChange={chooseAgent}
            options={agents.map((item) => ({
              value: item.id,
              label: `${item.name}（${item.online ? "在线" : "离线"}）${item.logChanges?" · "+item.logChanges+" 项变化":""}`,
            }))}
            placeholder={loading ? "加载 Agent…" : "选择采集 Agent"}
            ariaLabel="目标 Agent"
            className="min-w-0 flex-1"
          />
          <button type="button" className={SECONDARY_BUTTON} disabled={loading} onClick={()=>{onRefresh();setRevision(n=>n+1);}}>
            <RefreshCw aria-hidden="true" className="h-4 w-4" />刷新
          </button>
        </div>
        {agent && !canVerify && (
          <p className="text-sm text-amber-700 dark:text-amber-300">
            {agent.online && win ? "请先在 Windows 探针的 config.json 中配置 IIS 站点目录。" : agent.online ? "此 Agent 版本尚不支持日志源检查，请更新 Agent。" : "Agent 当前离线，上线后可检查日志源。"}
          </p>
        )}
      </div>

      {agent&&<>
      {!!view?.changes.length && <div role="status" className="space-y-2 rounded-lg bg-amber-50 p-3 text-sm text-amber-900 dark:bg-amber-950/40 dark:text-amber-200">
        <div className="flex items-center justify-between gap-2">
          <strong>服务与日志路径有 {view.changes.length} 项变化</strong>
          <button type="button" disabled={saving || !!pending} className={SECONDARY_BUTTON} onClick={()=>void changeCollection("ack")}>标为已读</button>
        </div>
        <ul className="max-h-40 overflow-auto">{view.changes.map(change=><li className="break-all" key={change}>{change}</li>)}</ul>
      </div>}
      {collectingAgent && active.map(activeSource=>{
        const stats=statsList.find(s=>s.path===activeSource.path);
        return (
        <div key={activeSource.path} className="flex flex-wrap items-center justify-between gap-3 rounded-lg bg-slate-50 p-3 text-sm dark:bg-slate-800/50">
          <div className="min-w-0 space-y-1">
            <p className="font-medium text-slate-900 dark:text-slate-100">
              {paused ? "采集已暂停，保留文件进度" : agent.online ? COLLECTION_STATUS[stats?.state ?? ""] ?? "等待 Agent 接收配置" : "Agent 离线"}
            </p>
            <p className="break-all font-mono text-slate-700 dark:text-slate-200">{activeSource.path}</p>
            {typeof stats?.confirmedLines === "number" && <p className="text-slate-500 dark:text-slate-400">
              本次运行已确认 {stats.confirmedLines} 行 · 无法解析 {stats.skippedLines ?? 0} 行 · 重试 {stats.retries??0} 次
            </p>}
          </div>
          <button type="button" disabled={saving || !!pending} className={SECONDARY_BUTTON}
            onClick={() => void changeCollection(smart?"remove":"stop",smart?activeSource.path:undefined)}>停止采集</button>
        </div>
      );})}

      <div className="grid gap-5 border-t border-slate-200 pt-4 lg:grid-cols-2 dark:border-slate-800">
        <div className="min-w-0 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h4 className="text-sm font-medium text-slate-900 dark:text-slate-100">自动发现</h4>
              <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">{discoveryOff ? "自动发现已关闭，可在节点采集设置中开启。" : smart ? (collectingAgent?"约每 10 分钟检查一次，确认后才采集，最多同时采集 8 个文件。":"根据运行中的服务、配置与写入情况推荐访问日志。"):"当前节点支持基础发现，可检查 Nginx 配置与常见日志路径。"}</p>
            </div>
            <button type="button" className={SECONDARY_BUTTON} disabled={!canVerify || discoveryOff || !!pending || saving}
              onClick={() => void runProbe("discover")}>发现日志</button>
          </div>
          {smart && view && <div className="space-y-1 text-xs text-slate-500 dark:text-slate-400">
            <p>上次发现 {new Date(view.at).toLocaleString("zh-CN")} · {view.candidates.length} 个候选</p>
            {!!view.services.length && <p>运行中的服务　{view.services.map(s=>serviceNames[s.service]+(s.port?" ("+s.port+")":"")).join("、")}</p>}
          </div>}
          {listed?.length === 0 && <p className="text-sm text-slate-500 dark:text-slate-400">未找到候选日志，可以手动填写路径。</p>}
          {!!listed?.length && (
            <ul className="max-h-96 space-y-2 overflow-auto" aria-label="候选日志">
              {listed.map((candidate) => (
                <li key={candidate.path}>
                  <button type="button" aria-pressed={path === candidate.path} disabled={!!pending}
                    onClick={() => {
                      choosePath(candidate.path);
                      const source=agent?.logCollections?.find(s=>s.path===candidate.path);
                      setDedicatedHost(source?.host??"");
                      setNginxFormat(source?.nginxFormat??"");
                      setJSONFields(source?.jsonFields?JSON.stringify(source.jsonFields):"");
                      setStartAtEnd(source?.startAtEnd??true);
                    }}
                    className="block w-full break-all rounded-lg border border-slate-200 px-3 py-2 text-left text-sm hover:bg-slate-50 aria-pressed:border-cyan-500 aria-pressed:bg-cyan-50 disabled:opacity-60 dark:border-slate-700 dark:hover:bg-slate-800 dark:aria-pressed:border-cyan-500 dark:aria-pressed:bg-cyan-950/40">
                    {candidate.confidence && <span className="mb-1 flex flex-wrap items-center gap-2 text-xs text-slate-600 dark:text-slate-300">
                      <strong className={candidate.confidence==="高"?"text-teal-700 dark:text-teal-300":""}>{candidate.confidence}可信度</strong>
                      {candidate.service && serviceNames[candidate.service]} {candidate.port && "端口 "+candidate.port}
                      {candidate.business && <span>建议业务 · {candidate.business}</span>}
                      {active.some(s=>s.path===candidate.path) && <span>已配置</span>}
                    </span>}
                    <span className="font-mono text-slate-800 dark:text-slate-100">{candidate.path}</span>
                    <span className="mt-1 block text-xs text-slate-500 dark:text-slate-400">
                      {[sourceNames[candidate.source],candidate.host,...candidate.evidence??[]].filter(Boolean).join(" · ")}
                    </span>
                    {candidate.verification && <span className="mt-1 block text-xs text-slate-600 dark:text-slate-300">
                      {candidate.verification.format?FORMAT_LABEL[candidate.verification.format]:STATUS_LABEL[candidate.verification.status]}
                      {" · HTTP 匹配 "}{candidate.verification.matchedLines}/{candidate.verification.sampledLines}
                    </span>}
                    <span className="mt-1 block text-xs text-slate-500 dark:text-slate-400">
                      文件更新于 {new Date(candidate.modifiedAt).toLocaleString("zh-CN")}
                    </span>
                  </button>
                </li>
              ))}
            </ul>
          )}
        </div>

        <form onSubmit={verify} className="min-w-0 space-y-2">
          <label htmlFor="log-source-path" className="text-sm font-medium text-slate-900 dark:text-slate-100">{win?"IIS 站点标识":"日志文件路径"}</label>
          <p className="text-sm text-slate-500 dark:text-slate-400">{win?"选择本机授权的 /iis/站点别名。日志缺少 cs-host 时，请在下方填写固定域名。":"选择一个候选日志，或填写目标机上的绝对路径。"}</p>
          <Input id="log-source-path" value={path} disabled={!canVerify || !!pending || saving}
            onChange={(event) => choosePath(event.target.value)}
            maxLength={4096} autoComplete="off" spellCheck={false} placeholder={win?"/iis/site1":"/var/log/nginx/access.log"} className="font-mono" />
          {collectingAgent && (
            <fieldset disabled={!canVerify || !!pending || saving} className="space-y-2">
              <label className="flex items-center gap-2 text-sm text-slate-700 dark:text-slate-200">
                <Checkbox checked={startAtEnd} onChange={(event) => {
                  setStartAtEnd(event.target.checked);
                  invalidateVerification();
                }} />
                首次接入只采集新增日志
              </label>
              <details key={agentId} open={win} className="space-y-2 text-sm text-slate-600 dark:text-slate-300">
                <summary className="cursor-pointer">域名与日志格式</summary>
                <label className="block space-y-1">
                  <span>专用日志的固定域名（选填）</span>
                  <Input value={dedicatedHost} maxLength={255} placeholder="app.example.com:80"
                    onChange={(event) => { setDedicatedHost(event.target.value); invalidateVerification(); }} />
                </label>
                {!win&&<><label className="block space-y-1">
                  <span>Nginx 日志模板（选填）</span>
                  <Input value={nginxFormat} maxLength={2048} placeholder="$time_iso8601 $request_method $uri $status"
                    onChange={(event) => { setNginxFormat(event.target.value); invalidateVerification(); }} />
                </label>
                <p className="text-xs leading-5 text-slate-500 dark:text-slate-400">
                  链路溯源需要日志实际记录 $upstream_addr。可同时记录 $request_id、$upstream_status、$request_time 和 $upstream_response_time。模板须与网关格式一致，平台不会改写 Nginx 配置。
                </p>
                <label className="block space-y-1">
                  <span>JSON 字段映射（选填）</span>
                  <Textarea value={jsonFields} rows={2} maxLength={1000}
                    placeholder={'{"timestamp":"ts","method":"verb","path":"route","status":"code"}'}
                    onChange={(event) => { setJSONFields(event.target.value); invalidateVerification(); }} />
                </label></>}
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
      </>}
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
            <button type="button" disabled={!canVerify || paused || saving || !!pending}
              className="rounded-lg bg-cyan-600 px-3 py-2 text-sm font-medium text-white hover:bg-cyan-500 disabled:opacity-50"
              onClick={() => void changeCollection(smart?"add":"start")}>{active.some(s=>s.path===path)?"更新日志源":active.length?(smart?"添加并采集":"应用日志源"):"开始采集"}</button>
          )}
        </div>
      )}
    </section>
  );
}
