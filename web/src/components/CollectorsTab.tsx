"use client";

import { useCallback, useEffect, useMemo, useState, type ChangeEvent, type FormEvent } from "react";
import { Check, Copy, Terminal } from "lucide-react";
import { AgentPackagesCard } from "@/components/AgentPackagesCard";
import { SshDeployPanel } from "@/components/SshDeployPanel";
import { RulesWhitelistsPanel } from "@/components/RulesWhitelistsPanel";
import { Input } from "@/components/ui/Input";
import { Pagination } from "@/components/ui/Pagination";
import { Select, type SelectOption } from "@/components/ui/Select";
import { TermTooltip } from "@/components/ui/TermTooltip";
import { appPath } from "@/lib/app-path";
import {
  apiFetch, formatRelativeTime,
  type AgentNodeDTO, type AgentsListResponse,
} from "@/lib/ui-types";

export interface CollectorsTabProps {
  onDataImported?: () => void;
}

type SubTab = "agents" | "har" | "rules";

interface HarImportResult { ok: boolean; parsedEvents: number; summary?: Record<string, unknown>; }

const SUMMARY_LABELS: Record<string, string> = {
  eventsProcessed: "已处理事件", assetsUpserted: "关联资产", endpointsUpserted: "发现接口",
  sensitiveFieldsUpserted: "敏感字段", factsCreated: "新增风险", factsUpdated: "更新风险",
  factsReopened: "复发风险", evidencesCreated: "留存证据", whitelistedSkipped: "白名单跳过",
};
const CARD_CLS = "min-w-0 rounded-xl border border-slate-200 bg-white p-4 shadow-sm dark:border-slate-800 dark:bg-slate-900";

type ManualAgentMode = "sniff" | "proxy" | "mirror" | "replay";

const AGENT_MODE_OPTIONS: SelectOption<ManualAgentMode>[] = [
  { value: "sniff", label: "sniff（零侵入旁路抓包 · 推荐）" },
  { value: "proxy", label: "proxy（代理）" },
  { value: "mirror", label: "mirror（镜像）" },
  { value: "replay", label: "replay（回放）" },
];

export function CollectorsTab({ onDataImported }: CollectorsTabProps) {
  const [subTab, setSubTab] = useState<SubTab>("agents");
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  const [agents, setAgents] = useState<AgentNodeDTO[]>([]);
  const [agentPage, setAgentPage] = useState(1);
  const [agentPageSize, setAgentPageSize] = useState(10);
  const [agentName, setAgentName] = useState("");
  const [agentMode, setAgentMode] = useState<ManualAgentMode>("sniff");
  const [manualIface, setManualIface] = useState("lo");
  const [manualPorts, setManualPorts] = useState("auto");
  const [createdToken, setCreatedToken] = useState<string | null>(null);
  const [createdMode, setCreatedMode] = useState<ManualAgentMode>("sniff");
  const [copied, setCopied] = useState(false);
  const [copiedCmd, setCopiedCmd] = useState(false);
  const [uninstallTargetId, setUninstallTargetId] = useState<string | null>(null);

  const [harFile, setHarFile] = useState<File | null>(null);
  const [harResult, setHarResult] = useState<HarImportResult | null>(null);
  const [uploading, setUploading] = useState(false);

  const loadAgents = useCallback(async () => {
    setLoading(true); setError(null);
    try {
      const data = await apiFetch<AgentsListResponse>("/api/v1/agents");
      setAgents(data.agents ?? []);
    } catch (e) { setError(e instanceof Error ? e.message : "加载采集 Agent 失败"); }
    finally { setLoading(false); }
  }, []);

  useEffect(() => {
    if (subTab === "agents") void loadAgents();
  }, [subTab, loadAgents]);

  async function handleCreateAgent(e: FormEvent) {
    e.preventDefault();
    if (!agentName.trim()) return;
    setError(null);
    try {
      const res = await apiFetch<{ ok: boolean; agent: AgentNodeDTO; token: string }>("/api/v1/agents", {
        method: "POST", body: JSON.stringify({ name: agentName.trim(), mode: agentMode }),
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
  const agentTotalPages = Math.max(1, Math.ceil(agents.length / agentPageSize));
  const safeAgentPage = Math.min(Math.max(1, agentPage), agentTotalPages);
  const pagedAgents = useMemo(() => {
    const start = (safeAgentPage - 1) * agentPageSize;
    return agents.slice(start, start + agentPageSize);
  }, [agents, safeAgentPage, agentPageSize]);

  return (
    <div className="w-full min-w-0 space-y-4">
      <div className="flex flex-wrap gap-2 border-b border-slate-200 pb-3 dark:border-slate-800">
        {([["agents", "采集 Agent"], ["har", "HAR 离线导入"], ["rules", "规则库与白名单"]] as const).map(([id, label]) => (
          <button key={id} type="button" onClick={() => { setSubTab(id); setError(null); }}
            className={`rounded-lg px-3.5 py-1.5 text-sm font-medium transition ${subTab === id ? "bg-cyan-600 text-white shadow-sm hover:bg-cyan-500 active:bg-cyan-700 dark:bg-cyan-600 dark:text-white dark:hover:bg-cyan-500" : "bg-slate-100 text-slate-700 hover:bg-slate-200 dark:bg-slate-800 dark:text-slate-300 dark:hover:bg-slate-700"}`}>
            {label}
          </button>
        ))}
      </div>

      {error && (
        <div className="rounded-lg border border-rose-300 bg-rose-50 px-3.5 py-2 text-sm text-rose-700 dark:border-rose-800 dark:bg-rose-950/60 dark:text-rose-300">
          {error}
        </div>
      )}

      {subTab === "agents" && (
        <div className="min-w-0 space-y-4">
          <div className="grid min-w-0 gap-4 xl:grid-cols-2">
            <SshDeployPanel
              agents={agents}
              serverUrl={serverUrl}
              selectedUninstallAgentId={uninstallTargetId}
              onClearUninstallAgent={() => setUninstallTargetId(null)}
              onDeployedOrUninstalled={() => void loadAgents()}
            />

            <div className={`${CARD_CLS} flex min-w-0 flex-col justify-between space-y-4`}>
              <form onSubmit={handleCreateAgent} className="min-w-0 space-y-3">
                <div className="min-w-0">
                  <div className="flex items-center gap-2">
                    <Terminal className="h-4 w-4 shrink-0 text-cyan-600 dark:text-cyan-400" />
                    <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                      手动创建 Token & 一行安装命令
                    </h3>
                  </div>
                  <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
                    适用于无 SSH 直连权限或需通过堡垒机/CI 批量安装的 Linux 主机，创建后直接生成一行 curl 安装命令。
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

                {agentMode === "sniff" && (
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
                  生成 Token 与安装命令
                </button>
              </form>

              {createdToken && (() => {
                const qs = new URLSearchParams({
                  server: serverUrl,
                  token: createdToken,
                  mode: createdMode,
                  ...(createdMode === "sniff"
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

                    <div className="space-y-1.5 pt-1">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="font-semibold text-emerald-800 dark:text-emerald-300">
                          一行安装命令（Linux 目标机粘贴回车即可自动注册 systemd 服务，无需修改 Nginx 配置）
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
{`ocula-agent --mode sniff --server ${serverUrl} --token ${createdToken} --iface ${manualIface.trim() || "lo"} --ports ${manualPorts.trim() || "auto"}
ocula-agent --mode proxy --server ${serverUrl} --token ${createdToken} --listen :18080 --target http://127.0.0.1:8080`}
                      </pre>
                    </details>
                  </div>
                );
              })()}
            </div>
          </div>

          <AgentPackagesCard serverUrl={serverUrl} token={createdToken ?? undefined} />

          <div className={CARD_CLS}>
            <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="border-b border-slate-200 text-xs text-slate-500 dark:border-slate-800 dark:text-slate-400">
                <tr>
                  <th className="py-2 pr-3">名称</th><th className="py-2 pr-3">前缀</th><th className="py-2 pr-3"><span className="inline-flex items-center">模式<TermTooltip termKey="agent_modes" /></span></th>
                  <th className="py-2 pr-3">在线 / 心跳时间</th><th className="py-2 pr-3">状态</th><th className="py-2 text-right">操作</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                {agents.length === 0 ? (
                  <tr><td colSpan={6} className="py-6 text-center text-slate-500 dark:text-slate-400">{loading ? "加载中..." : "暂无采集 Agent"}</td></tr>
                ) : pagedAgents.map((a) => (
                  <tr key={a.id} className="text-slate-800 dark:text-slate-200">
                    <td className="py-2.5 pr-3 font-medium">{a.name}</td>
                    <td className="py-2.5 pr-3 font-mono text-xs">{a.tokenPrefix}</td>
                    <td className="py-2.5 pr-3 text-xs uppercase">{a.mode}</td>
                    <td className="py-2.5 pr-3 text-xs">
                      <span className={`mr-1.5 inline-block h-2 w-2 rounded-full ${a.online ? "bg-emerald-500" : "bg-slate-400"}`} />
                      {a.online ? "在线" : "离线"} · {formatRelativeTime(a.lastHeartbeatAt)}
                    </td>
                    <td className="py-2.5 pr-3 text-xs">
                      <span className={`rounded-full px-2 py-0.5 font-medium ${a.status === "active" ? "bg-emerald-100 text-emerald-800 dark:bg-emerald-950/60 dark:text-emerald-300" : "bg-slate-200 text-slate-600 dark:bg-slate-800 dark:text-slate-400"}`}>
                        {a.status === "active" ? "有效" : "已吊销"}
                      </span>
                    </td>
                    <td className="py-2.5 text-right">
                      {a.status === "active" && (
                        <div className="inline-flex items-center gap-1.5">
                          <button
                            type="button"
                            onClick={() => setUninstallTargetId(a.id)}
                            className="rounded-md border border-slate-300 px-2.5 py-1 text-xs text-slate-700 hover:bg-slate-100 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800"
                          >
                            SSH 卸载
                          </button>
                          <button type="button" onClick={() => handleRevokeAgent(a.id)} className="rounded-md border border-rose-300 px-2.5 py-1 text-xs text-rose-700 hover:bg-rose-50 dark:border-rose-800 dark:text-rose-300 dark:hover:bg-rose-950/50">
                            吊销
                          </button>
                        </div>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
            </div>
            <Pagination
              compact
              page={safeAgentPage}
              pageSize={agentPageSize}
              total={agents.length}
              totalPages={agentTotalPages}
              pageSizeOptions={[10, 20, 50]}
              onPageChange={setAgentPage}
              onPageSizeChange={(n) => {
                setAgentPageSize(n);
                setAgentPage(1);
              }}
              className="mt-3 border-t border-slate-200 pt-3 dark:border-slate-800"
            />
          </div>
        </div>
      )}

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

      {subTab === "rules" && <RulesWhitelistsPanel />}
    </div>
  );
}
