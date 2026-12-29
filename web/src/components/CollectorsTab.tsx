"use client";

import { agentFilters, type NodeQuery, type NodeSummary } from "@/lib/agent-management";
import { useCallback, useEffect, useRef, useState, type ChangeEvent, type FormEvent } from "react";
import { Check, Copy, Terminal } from "lucide-react";
import dynamic from "next/dynamic";
import { AgentNodes } from "./AgentNodes";
import { AgentEnrollmentPanel } from "./AgentEnrollmentPanel";
import { useReadOnly } from "@/lib/read-only";
import { AgentPackagesCard } from "@/components/AgentPackagesCard";
import { LogSourcesPanel } from "@/components/LogSourcesPanel";
import { SshDeployPanel } from "@/components/SshDeployPanel";
import { KnowledgePanel, PassivePanel } from "./KnowledgePanel";
import { ExternalAlertsPanel } from "./ExternalAlertsPanel";
import { EnginesPanel } from "./EnginesPanel";
import { RuleSourcesPanel } from "./RuleSourcesPanel";
import { RulesWhitelistsPanel } from "@/components/RulesWhitelistsPanel";
import { Input } from "@/components/ui/Input";
import { Select, type SelectOption } from "@/components/ui/Select";
import { TermTooltip } from "@/components/ui/TermTooltip";
import { appPath } from "@/lib/app-path";
import {
  apiFetch,
  type AgentNodeDTO, type AgentsListResponse,
} from "@/lib/ui-types";

const Quality=dynamic(()=>import("./ObservationsTab"));

export interface CollectorsTabProps {
  management?:boolean;
  engines?:boolean;
  sessionAgent?:string;
  onConfigure?:(id:string)=>void;
  onAgents?:()=>void;
  onAttacks?:()=>void;
  onFact?:(id:string)=>void;
  onDataImported?: () => void;
}

type SubTab = "quality" | "deploy" | "packages" | "agents" | "log-sources" | "har" | "rules" | "sources" | "knowledge" | "passive" | "external" | "engines";

interface HarImportResult { ok: boolean; parsedEvents: number; summary?: Record<string, unknown>; }

const SUMMARY_LABELS: Record<string, string> = {
  eventsProcessed: "已处理事件", assetsUpserted: "关联资产", endpointsUpserted: "发现接口",
  sensitiveFieldsUpserted: "敏感字段", factsCreated: "新增风险", factsUpdated: "更新风险",
  factsReopened: "复发风险", evidencesCreated: "留存证据", whitelistedSkipped: "白名单跳过",
};
const CARD_CLS = "min-w-0 rounded-xl border border-slate-200 bg-white p-4 shadow-sm dark:border-slate-800 dark:bg-slate-900";

type ManualAgentMode = "windows" | "unified" | "sniff" | "proxy" | "mirror" | "replay" | "logs";

const AGENT_MODE_OPTIONS: SelectOption<ManualAgentMode>[] = [
  { value: "unified", label: "统一 Agent（Linux · 推荐）" },
  { value: "windows", label: "Windows 统一探针（x64）" },
  { value: "sniff", label: "sniff（零侵入旁路抓包）" },
  { value: "proxy", label: "proxy（代理）" },
  { value: "mirror", label: "mirror（镜像）" },
  { value: "replay", label: "replay（回放）" },
  { value: "logs", label: "logs（只读访问日志）" },
];

export function CollectorsTab({ onDataImported,onFact,onAttacks,onAgents, onConfigure, sessionAgent, management=false, engines=false }: CollectorsTabProps) {
  const readOnly = useReadOnly();
  const [qualityAgent,selectQualityAgent]=useState("");
  const [reference,setReference]=useState<{source:string;topic:string}>();
  const [subTab, setSubTab] = useState<SubTab>(management?"agents":engines?"engines":"rules");
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  const [params, setParams] = useState<NodeQuery>({filter:agentFilters[0],query:"",page:1,size:10});
  const [summary, setSummary] = useState<NodeSummary>();
  const agentRequest = useRef<AbortController | null>(null);
  const [agents, setAgents] = useState<AgentNodeDTO[]>([]);
  const [release,setRelease]=useState<string|null>(null);
  const [upgrade,setUpgrade]=useState<{id:string;release:string}>();
  const [logTarget,setLogTarget]=useState("");
  const [agentName, setAgentName] = useState("");
  const [agentMode, setAgentMode] = useState<ManualAgentMode>("unified");
  const [manualIface, setManualIface] = useState("lo");
  const [manualPorts, setManualPorts] = useState("auto");
  const [createdToken, setCreatedToken] = useState<string | null>(null);
  const [createdMode, setCreatedMode] = useState<ManualAgentMode>("unified");
  const [copied, setCopied] = useState(false);
  const [copiedCmd, setCopiedCmd] = useState(false);
  const [uninstallTargetId, setUninstallTargetId] = useState<string | null>(null);

  const [harFile, setHarFile] = useState<File | null>(null);
  const [harResult, setHarResult] = useState<HarImportResult | null>(null);
  const [uploading, setUploading] = useState(false);

  const nodeQuery = subTab==="agents" ? "?" + new URLSearchParams({
    ...(sessionAgent ? {focus:sessionAgent} : {}),
    view:"nodes", filter:params.filter, q:params.query, page:String(params.page), pageSize:String(params.size),
  }) : "";
  const loadAgents = useCallback(async () => {
    agentRequest.current?.abort();
    const controller = new AbortController();
    agentRequest.current = controller;
    setLoading(true); setError(null);
    try {
      const data = await apiFetch<AgentsListResponse & {summary?:NodeSummary}>("/api/v1/agents"+nodeQuery,{signal:controller.signal});
      if (controller.signal.aborted) return;
      setSummary(data.summary);
      setAgents(data.agents ?? []);
      setRelease(data.release??null);
    } catch (e) { if (!controller.signal.aborted) setError(e instanceof Error ? e.message : "加载采集 Agent 失败"); }
    finally { if (!controller.signal.aborted) setLoading(false); }
  }, [nodeQuery]);

  useEffect(() => {
    if (subTab!=="agents" && subTab!=="log-sources" && subTab!=="deploy") return;
    const start=setTimeout(loadAgents,subTab==="agents" && params.query ? 220 : 0);
    const timer=subTab==="deploy" ? undefined : setInterval(loadAgents,30000);
    return ()=>{clearTimeout(start);clearInterval(timer);agentRequest.current?.abort();};
  }, [subTab, loadAgents, params.query]);

  async function handleCreateAgent(e: FormEvent) {
    e.preventDefault();
    if (!agentName.trim()) return;
    setError(null);
    try {
      const res = await apiFetch<{ ok: boolean; agent: AgentNodeDTO; token: string }>("/api/v1/agents", {
        method: "POST", body: JSON.stringify({ name: agentName.trim(), mode: agentMode==="windows"?"unified":agentMode }),
      });
      setCreatedToken(res.token);
      setCreatedMode(agentMode);
      setCopied(false);
      setCopiedCmd(false);
      setAgentName("");
      await loadAgents();
    } catch (err) { setError(err instanceof Error ? err.message : "创建 Agent 失败"); }
  }

  async function handleRevokeAgent(id: string) {
    setError(null);
    try {
      await apiFetch(`/api/v1/agents/${id}`, { method: "DELETE" });
      await loadAgents();
    } catch (err) { setError(err instanceof Error ? err.message : "吊销 Agent 失败"); }
  }

  async function handleCopyToken() {
    if (!createdToken) return;
    try {
      await navigator.clipboard.writeText(createdToken);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch { setError("复制失败，请手动复制 Token"); }
  }

  async function handleCopyInstallCmd(cmd: string) {
    try {
      await navigator.clipboard.writeText(cmd);
      setCopiedCmd(true);
      setTimeout(() => setCopiedCmd(false), 2000);
    } catch { setError("复制失败，请手动复制安装命令"); }
  }

  function handleFileChange(e: ChangeEvent<HTMLInputElement>) {
    setHarFile(e.target.files?.[0] ?? null); setHarResult(null); setError(null);
  }

  async function handleImportHar(e: FormEvent) {
    e.preventDefault();
    if (!harFile) return;
    setUploading(true); setError(null);
    try {
      const fd = new FormData();
      fd.append("file", harFile);
      const res = await apiFetch<HarImportResult>("/api/v1/ingest/har", { method: "POST", body: fd });
      setHarResult(res);
      onDataImported?.();
    } catch (err) { setError(err instanceof Error ? err.message : "导入 HAR 失败"); }
    finally { setUploading(false); }
  }

  const origin = typeof window !== "undefined" ? window.location.origin : "http://localhost:3000";
  const serverUrl = `${origin}${appPath()}`;
  const tabs=management ? [["agents","节点与健康"],["quality","采集质量"],["deploy","部署与维护"],["packages","安装包下载"],["log-sources","日志源"]] as const :
    engines ? [["engines","引擎管理"],["external","第三方告警"]] as const :
    [["rules","规则库与白名单"],["passive","被动检测"],["har","HAR 离线导入"]] as const;
  const activeTab = subTab === "sources" ? "rules" : subTab === "knowledge" ? "passive" : subTab;
  const changes=summary?.changes??agents.reduce((count,a)=>count+(a.status==="active"?a.logChanges??0:0),0);
  function clearTarget() {setUpgrade(undefined);setUninstallTargetId(null);}
  return (
    <div className="w-full min-w-0 space-y-4">
      <div className="flex flex-wrap gap-2 border-b border-slate-200 pb-3 dark:border-slate-800">
        {tabs.map(([id, label]) => (
          <button key={id} type="button" aria-pressed={activeTab === id} onClick={() => { if (id!==subTab) {clearTarget(); setLogTarget(""); setReference(undefined);} setSubTab(id); setError(null); }}
            className={`rounded-lg px-3.5 py-1.5 text-sm font-medium transition ${activeTab === id ? "bg-cyan-600 text-white shadow-sm hover:bg-cyan-500 active:bg-cyan-700 dark:bg-cyan-600 dark:text-white dark:hover:bg-cyan-500" : "bg-slate-100 text-slate-700 hover:bg-slate-200 dark:bg-slate-800 dark:text-slate-300 dark:hover:bg-slate-700"}`}>
            {label}{id==="log-sources" && changes>0 && <span className="ml-2 rounded-full bg-amber-100 px-2 py-0.5 text-xs text-amber-900">{changes} 项变化</span>}
          </button>
        ))}
      </div>

      {error && (
        <div className="rounded-lg border border-rose-300 bg-rose-50 px-3.5 py-2 text-sm text-rose-700 dark:border-rose-800 dark:bg-rose-950/60 dark:text-rose-300">
          {error}
        </div>
      )}

      {subTab==="quality" && <Quality view="quality" agent={qualityAgent} setAgent={selectQualityAgent} onConfigure={id=>{setSubTab("agents");setParams({filter:agentFilters[0],query:"",page:1,size:params.size});onConfigure?.(id);}}/>}
      {subTab==="agents" && <AgentNodes sessionAgent={sessionAgent} params={params} change={setParams} summary={summary} agents={summary?agents:[]} loading={loading} release={release} refresh={loadAgents}
        logs={id=>{setLogTarget(id);setSubTab("log-sources");}} revoke={handleRevokeAgent} download={()=>setSubTab("packages")} manage={(id,update)=>{
          clearTarget();
          if (id && update && release) setUpgrade({id,release});
          else if (id) setUninstallTargetId(id);
          setSubTab("deploy");
        }}/>}
      {subTab==="packages" && <AgentPackagesCard serverUrl={serverUrl} windows={createdMode==="windows"} unified={createdMode==="unified"} token={createdMode==="windows"?undefined:createdToken??undefined}/>}
      {subTab === "deploy" && (
        <div className="min-w-0 space-y-4">
          {!upgrade && !uninstallTargetId && <p className="text-sm leading-6 text-slate-600 dark:text-slate-300">
            统一 Agent 上线后，可在「节点与健康 → 采集设置」开启网络会话采集、DNS 域名关联和进程名称关联。三项默认关闭。需要 Windows 旁路采集时，建议先到「安装包下载」查看 Npcap 版本和安装步骤，再生成安装码。
          </p>}
          <div className="grid min-w-0 gap-4 xl:grid-cols-2">
            <SshDeployPanel
              agents={agents}
              serverUrl={serverUrl}
              upgrade={upgrade}
              selectedUninstallAgentId={uninstallTargetId}
              onClearUninstallAgent={clearTarget}
              onDeployedOrUninstalled={() => void loadAgents()}
            />

            <div className={`${CARD_CLS} flex min-w-0 flex-col justify-between space-y-4`}>
              {!readOnly && <AgentEnrollmentPanel />}
              <details open={!!createdToken}>
              <summary className="cursor-pointer text-sm font-medium text-cyan-700 dark:text-cyan-300">旧版探针 · 手动创建 Token 与安装命令</summary>
              <form onSubmit={handleCreateAgent} className="mt-3 min-w-0 space-y-3">
                <div className="min-w-0">
                  <div className="flex items-center gap-2">
                    <Terminal className="h-4 w-4 shrink-0 text-cyan-600 dark:text-cyan-400" />
                    <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                      手动创建 Token & 一行安装命令
                    </h3>
                  </div>
                  <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
                    {agentMode==="windows"?"每台 Windows Server 单独创建一个 Token。使用独立安装包，无需填写抓包网卡或端口。":"适用于无 SSH 直连权限或需通过堡垒机/CI 批量安装的 Linux 主机，创建后直接生成一行 curl 安装命令。"}
                  </p>
                </div>

                <div className="grid min-w-0 gap-3 sm:grid-cols-2">
                  <div className="min-w-0">
                    <label className="mb-1 block text-xs font-medium text-slate-600 dark:text-slate-400">Agent 名称</label>
                    <Input size="md" value={agentName} onChange={(e) => setAgentName(e.target.value)} placeholder="如 prod-gateway-sniff" required />
                  </div>
                  <div className="min-w-0">
                    <div className="mb-1 flex items-center">
                      <label className="text-xs font-medium text-slate-600 dark:text-slate-400">采集模式</label>
                      <TermTooltip termKey="agent_modes" />
                    </div>
                    <Select<ManualAgentMode>
                      size="md"
                      ariaLabel="采集模式"
                      value={agentMode}
                      onChange={setAgentMode}
                      options={AGENT_MODE_OPTIONS}
                    />
                  </div>
                </div>

                {(agentMode === "sniff" || agentMode === "unified") && (
                  <div className="grid min-w-0 gap-3 sm:grid-cols-2">
                    <div className="min-w-0">
                      <label className="mb-1 block text-xs font-medium text-slate-600 dark:text-slate-400">监听网卡（默认 lo）</label>
                      <Input size="md" value={manualIface} onChange={(e) => setManualIface(e.target.value)} placeholder="lo" />
                    </div>
                    <div className="min-w-0">
                      <label className="mb-1 block text-xs font-medium text-slate-600 dark:text-slate-400">业务端口（默认 auto）</label>
                      <Input size="md" value={manualPorts} onChange={(e) => setManualPorts(e.target.value)} placeholder="auto 或 8080,8443" />
                    </div>
                  </div>
                )}

                <button type="submit" className="h-9 rounded-lg bg-cyan-600 px-4 text-sm font-medium text-white transition-colors hover:bg-cyan-500 active:bg-cyan-700 dark:bg-cyan-600 dark:text-white dark:hover:bg-cyan-500">
                  {agentMode==="windows"?"生成 Windows 探针 Token":"生成 Token 与安装命令"}
                </button>
              </form>

              {createdToken && (() => {
                const qs = new URLSearchParams({
                  server: serverUrl,
                  template: "1",
                  mode: createdMode,
                  ...(createdMode === "sniff" || createdMode === "unified"
                    ? { iface: manualIface.trim() || "lo", ports: manualPorts.trim() || "auto" }
                    : {}),
                }).toString();
                const installCmd = `curl -fsSL "${serverUrl}/api/v1/agents/install.sh?${qs}" | sudo bash`;
                return (
                  <div className="min-w-0 space-y-2.5 rounded-xl border border-amber-300 bg-amber-50 p-3.5 text-xs dark:border-amber-700 dark:bg-amber-950/40">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="font-semibold text-amber-900 dark:text-amber-200">
                        一次性明文 Token（仅显示本次，请妥善保存）
                      </span>
                      <button
                        type="button"
                        onClick={handleCopyToken}
                        className="inline-flex items-center gap-1 rounded-md bg-amber-600 px-2.5 py-1 text-xs font-medium text-white hover:bg-amber-700"
                      >
                        {copied ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                        <span>{copied ? "已复制" : "复制 Token"}</span>
                      </button>
                    </div>
                    <code className="block break-all rounded-lg bg-white/90 px-3 py-1.5 font-mono text-xs text-slate-900 dark:bg-slate-950 dark:text-amber-200">
                      {createdToken}
                    </code>

                    {createdMode==="windows"?<div className="space-y-1.5 pt-1">
                      <strong>Windows Server x64 · 独立只读探针</strong>
                      <a className="block font-medium text-cyan-700 underline dark:text-cyan-300" href={appPath("/api/v1/agents/packages/windows?format=exe")} download="ocula-windows-amd64-setup.exe">下载 Windows 一键安装 EXE（未签名试用版）</a>
                      <button type="button" className="font-medium text-cyan-700 underline dark:text-cyan-300" onClick={() => setSubTab("packages")}>查看 Windows 安装步骤与配置示例</button>
                      <p>核对安装包后双击 EXE，确认管理员授权，填写控制台 HTTPS 地址{serverUrl.startsWith("https://") && <code className="break-all"> {serverUrl}</code>}，粘贴上方 Token，点击「一键安装」。</p>
                      <p>在「节点与健康」确认心跳。默认只采集主机指标，按需授权事件日志并在「日志源」验证 IIS 站点。</p>
                    </div>:<>
                    <div className="space-y-1.5 pt-1">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="font-semibold text-emerald-800 dark:text-emerald-300">
                          一行安装命令（Linux 运行后按提示输入上方 Token）
                        </span>
                        <button
                          type="button"
                          onClick={() => void handleCopyInstallCmd(installCmd)}
                          className="inline-flex items-center gap-1 rounded-md bg-emerald-600 px-2.5 py-1 text-xs font-medium text-white hover:bg-emerald-700"
                        >
                          {copiedCmd ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                          <span>{copiedCmd ? "已复制命令" : "复制安装命令"}</span>
                        </button>
                      </div>
                      <pre className="overflow-x-auto rounded-lg bg-slate-900 p-2.5 text-xs text-emerald-300">
                        {installCmd}
                      </pre>
                    </div>

                    <details className="text-slate-600 dark:text-slate-400">
                      <summary className="cursor-pointer font-medium hover:text-slate-900 dark:hover:text-slate-200">
                        查看手动前台运行命令
                      </summary>
                      <pre className="mt-1.5 overflow-x-auto rounded-lg bg-slate-900 p-2.5 text-xs text-slate-100">
{createdMode === "unified" ? `ocula-agent --mode unified --server ${serverUrl} --token ${createdToken} --iface ${manualIface.trim() || "lo"} --ports ${manualPorts.trim() || "auto"}` : createdMode === "logs" ? `ocula-agent --mode logs --server ${serverUrl} --token ${createdToken}` : `ocula-agent --mode sniff --server ${serverUrl} --token ${createdToken} --iface ${manualIface.trim() || "lo"} --ports ${manualPorts.trim() || "auto"}
ocula-agent --mode proxy --server ${serverUrl} --token ${createdToken} --listen :18080 --target http://127.0.0.1:8080`}
                      </pre>
                    </details></>}
                  </div>
                );
              })()}
              </details>
            </div>
          </div>

        </div>
      )}

      {subTab === "log-sources" && <LogSourcesPanel initialAgent={logTarget} agents={agents} loading={loading} onRefresh={loadAgents} />}

      {subTab === "har" && (
        <div className="space-y-4">
          <form onSubmit={handleImportHar} className={`${CARD_CLS} space-y-4`}>
            <div>
              <h3 className="inline-flex items-center text-sm font-semibold text-slate-900 dark:text-slate-100">
                <span>上传 HAR / JSON 流量文件</span>
                <TermTooltip termKey="agent_modes" />
              </h3>
              <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">支持 Chrome DevTools / Charles / Proxyman 导出的 HAR 1.2（最大 20MB）。</p>
            </div>
            <label className="flex cursor-pointer flex-col items-center justify-center rounded-xl border-2 border-dashed border-slate-300 bg-slate-50 px-4 py-8 text-center transition-colors hover:border-cyan-500 dark:border-slate-700 dark:bg-slate-950/50 dark:hover:border-cyan-500">
              <input type="file" accept=".har,.json,application/json" onChange={handleFileChange} className="sr-only" />
              <span className="text-sm font-medium text-slate-700 dark:text-slate-200">{harFile ? `已选择：${harFile.name}` : "点击选择 .har 或 .json 文件"}</span>
              {harFile && <span className="mt-1 text-xs text-slate-500 dark:text-slate-400">{(harFile.size / 1024).toFixed(1)} KB</span>}
            </label>
            <button type="submit" disabled={!harFile || uploading} className="rounded-lg bg-cyan-600 px-4 py-2 text-sm font-medium text-white transition-colors hover:bg-cyan-500 active:bg-cyan-700 disabled:cursor-not-allowed disabled:opacity-50 dark:bg-cyan-600 dark:text-white dark:hover:bg-cyan-500">
              {uploading ? "正在导入分析..." : "开始导入"}
            </button>
          </form>

          {harResult && (
            <div className="rounded-xl border border-emerald-300 bg-emerald-50 p-4 dark:border-emerald-800 dark:bg-emerald-950/40">
              <div className="text-sm font-semibold text-emerald-900 dark:text-emerald-200">导入完成：共解析 {harResult.parsedEvents} 条请求事件</div>
              {harResult.summary && (
                <div className="mt-3 grid grid-cols-2 gap-2 sm:grid-cols-4">
                  {Object.entries(harResult.summary).filter(([, v]) => typeof v === "number" || typeof v === "string").map(([k, v]) => (
                    <div key={k} className="rounded-lg border border-emerald-200 bg-white/80 px-3 py-2 dark:border-emerald-900 dark:bg-slate-900/70">
                      <div className="text-xs text-slate-500 dark:text-slate-400">{SUMMARY_LABELS[k] ?? k}</div>
                      <div className="text-base font-semibold text-slate-900 dark:text-slate-100">{String(v)}</div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}
        </div>
      )}

      {subTab === "rules" && <RulesWhitelistsPanel onSources={()=>setSubTab("sources")} />}
      {subTab === "knowledge" && <KnowledgePanel onFact={onFact} initialSource={reference?.source} initialTopic={reference?.topic} onPassive={()=>setSubTab("passive")}/>}
      {subTab === "external" && <ExternalAlertsPanel onFact={onFact}/>}
      {subTab === "engines" && <EnginesPanel onAgents={onAgents} onAlerts={()=>setSubTab("external")}/>}
      {subTab === "passive" && <PassivePanel onFact={onFact} onAttacks={onAttacks} onReference={(source,topic)=>{setReference({source,topic});setSubTab("knowledge");}}/>}
      {subTab === "sources" && <RuleSourcesPanel onBack={()=>setSubTab("rules")} />}
    </div>
  );
}
