"use client";

import { useEffect, useState, type FormEvent } from "react";
import {
  CheckCircle2,
  Loader2,
  ShieldCheck,
  Terminal,
  Trash2,
  XCircle,
} from "lucide-react";
import { ConfirmDialog } from "@/components/ui/ConfirmDialog";
import { Input, Textarea } from "@/components/ui/Input";
import { Select, type SelectOption } from "@/components/ui/Select";
import { TermTooltip } from "@/components/ui/TermTooltip";
import { appPath } from "@/lib/app-path";
import { apiFetch, type AgentNodeDTO } from "@/lib/ui-types";

export interface SshDeployStepDTO {
  step: string;
  ok: boolean;
  message: string;
}

interface SshDeployResponse {
  ok: boolean;
  agent?: AgentNodeDTO;
  steps: SshDeployStepDTO[];
  error?: string;
}

interface SshUninstallResponse {
  ok: boolean;
  steps: SshDeployStepDTO[];
  agentRevoked?: boolean;
  error?: string;
}

type SshDeployMode = "unified" | "sniff" | "proxy" | "mirror" | "logs";
type DeploySelection = SshDeployMode | "sniff_proxy";
type AuthType = "password" | "privateKey";

const SSH_MODE_OPTIONS: SelectOption<SshDeployMode>[] = [
  {value:"unified",label:"统一 Agent（Linux · 推荐）", description:"主机监控、服务发现、多日志源与可选旁路采集"},
  {value:"logs",label:"logs（只读访问日志）"},
  {
    value: "sniff",
    label: "sniff（零侵入旁路抓包）",
    description: "不修改任何 Nginx / 业务配置，自动监听本机端口",
  },
  {
    value: "proxy",
    label: "proxy（反向代理）",
    description: "监听指定端口并转发到上游业务服务",
  },
  {
    value: "mirror",
    label: "mirror（流量镜像）",
    description: "接收网关镜像流量进行旁路解析",
  },
];

const DEPLOY_OPTIONS: SelectOption<DeploySelection>[] = [
  ...SSH_MODE_OPTIONS,
  { value: "sniff_proxy", label: "旁路抓包 + 反向代理（Linux 同机运行）", description: "分别安装两套服务和采集配置" },
];

const AUTH_TYPE_OPTIONS: SelectOption<AuthType>[] = [
  { value: "password", label: "SSH 密码认证" },
  { value: "privateKey", label: "SSH 私钥认证" },
];

export interface SshDeployPanelProps {
  agents: AgentNodeDTO[];
  serverUrl: string;
  selectedUninstallAgentId?: string | null;
  upgrade?:{id:string;release:string};
  onClearUninstallAgent?: () => void;
  onDeployedOrUninstalled: () => void;
}

export function SshDeployPanel({
  agents,
  serverUrl: defaultServerUrl,
  selectedUninstallAgentId, upgrade,
  onClearUninstallAgent,
  onDeployedOrUninstalled,
}: SshDeployPanelProps) {
  const [panelMode, setPanelMode] = useState<"deploy" | "uninstall" | "upgrade">("deploy");

  const [name, setName] = useState("prod-agent");
  const [mode, setMode] = useState<DeploySelection>("unified");
  const [uninstallMode, setUninstallMode] = useState<SshDeployMode>("sniff");
  const usesSniff = mode === "unified" || mode === "sniff" || mode === "sniff_proxy";
  const usesProxy = mode === "proxy" || mode === "sniff_proxy";
  const [host, setHost] = useState("");
  const [port, setPort] = useState("22");
  const [username, setUsername] = useState("root");
  const [authType, setAuthType] = useState<AuthType>("password");
  const [password, setPassword] = useState("");
  const [privateKey, setPrivateKey] = useState("");
  const [passphrase, setPassphrase] = useState("");

  const [iface, setIface] = useState("lo");
  const [ports, setPorts] = useState("auto");
  const [listen, setListen] = useState("127.0.0.1:18080");
  const [target, setTarget] = useState("http://127.0.0.1:8080");
  const [serverUrl, setServerUrl] = useState(defaultServerUrl);
  const [uninstallAgentId, setUninstallAgentId] = useState<string>("");

  const [confirmUninstall, setConfirmUninstall] = useState(false);
  const [confirmSavedUpgrade, setConfirmSavedUpgrade] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [steps, setSteps] = useState<SshDeployStepDTO[]>([]);
  const [resultOk, setResultOk] = useState<boolean | null>(null);
  const [resultError, setResultError] = useState<string | null>(null);
  const upgrading=panelMode==="upgrade";
  const upgradeTarget=agents.find(a=>a.id===upgrade?.id);
  const savedSsh = upgrading ? upgradeTarget?.sshDevice ?? null : null;
  const selectedUninstallMode = agents.find((agent) => agent.id === selectedUninstallAgentId)?.mode;

  useEffect(() => {
    setServerUrl((prev) => (prev === `http://localhost:3000${appPath()}` && defaultServerUrl ? defaultServerUrl : prev || defaultServerUrl));
  }, [defaultServerUrl]);

  useEffect(() => {
    if (upgrade) {
      setPanelMode("upgrade");
      setResultOk(null);setResultError(null);setSteps([]);
      const target = agents.find((a) => a.id === upgrade.id);
      if (target?.sshDevice) {
        setHost(target.sshDevice.host);
        setPort(String(target.sshDevice.port));
        setUsername(target.sshDevice.username);
      }
    } else if (selectedUninstallAgentId) {
      setUninstallAgentId(selectedUninstallAgentId);
      setUninstallMode(selectedUninstallMode === "unified" || selectedUninstallMode === "logs" || selectedUninstallMode === "proxy" || selectedUninstallMode === "mirror" ? selectedUninstallMode : "sniff");
      setPanelMode("uninstall");
      setSteps([]);
      setResultOk(null);
      setResultError(null);
    }
  }, [agents, selectedUninstallAgentId, selectedUninstallMode, upgrade]);

  const activeAgentOptions: SelectOption<string>[] = [
    { value: "", label: "仅卸载目标机服务（不吊销控制台 Token）" },
    ...agents
      .filter((a) => a.status === "active" && a.mode === uninstallMode)
      .map((a) => ({
        value: a.id,
        label: `${a.name} (${a.tokenPrefix})`,
        description: `模式: ${a.mode}`,
      })),
  ];

  async function handleDeploy(e: FormEvent) {
    e.preventDefault();
    if (!name.trim() || !host.trim()) return;
    setSubmitting(true);
    setSteps([]);
    setResultOk(null);
    setResultError(null);

    try {
      const modes: SshDeployMode[] = mode === "sniff_proxy" ? ["sniff", "proxy"] : [mode];
      for (const deployMode of modes) {
        const res = await apiFetch<SshDeployResponse>("/api/v1/agents/ssh-deploy", {
          method: "POST",
          body: JSON.stringify({
            name: modes.length > 1 ? `${name.trim().slice(0, 114)}-${deployMode}` : name.trim(),
            host: host.trim(),
            port: Number(port) || 22,
            username: username.trim() || "root",
            authType,
            ...(authType === "password"
              ? { password }
              : { privateKey, passphrase: passphrase || undefined }),
            mode: deployMode,
            iface: deployMode === "unified" || deployMode === "sniff" || deployMode === "mirror" ? iface.trim() || "lo" : undefined,
            ports: deployMode === "unified" || deployMode === "sniff" ? ports.trim() || "auto" : undefined,
            listen: deployMode === "proxy" || deployMode === "mirror" ? listen.trim() || "127.0.0.1:18080" : undefined,
            target: deployMode === "proxy" ? target.trim() : undefined,
            serverUrl: serverUrl.trim() || defaultServerUrl,
          }),
        });
        setSteps((prev) => [...prev, ...(res.steps ?? []).map((step) => ({ ...step, step: `${deployMode} · ${step.step}` }))]);
        if (!res.ok) {
          throw new Error(`${deployMode} 部署失败。${res.error ?? "请检查步骤日志"}`);
        }
      }
      setResultOk(true);
    } catch (err) {
      setResultOk(false);
      setResultError(err instanceof Error ? err.message : "SSH 在线部署请求失败");
    } finally {
      setPassword("");
      setPrivateKey("");
      setPassphrase("");
      setSubmitting(false);
      onDeployedOrUninstalled();
    }
  }

  async function handleMaintenance() {
    if (!host.trim()) return;
    setSubmitting(true);
    setSteps([]);
    setResultOk(null);
    setResultError(null);

    try {
      const res = await apiFetch<SshUninstallResponse>(upgrading?"/api/v1/agents/ssh-upgrade":"/api/v1/agents/ssh-uninstall", {
        method: "POST",
        body: JSON.stringify({
          host: host.trim(),
          port: Number(port) || 22,
          username: username.trim() || "root",
          authType,
          ...(authType === "password"
            ? { password }
            : { privateKey, passphrase: passphrase || undefined }),
          ...(upgrading ? {agentId:upgrade?.id,release:upgrade?.release} : {agentId:uninstallAgentId||undefined,mode:uninstallMode}),
        }),
      });

      setSteps(res.steps ?? []);
      setResultOk(res.ok);
      setResultError(res.ok ? null : res.error ?? "SSH 操作失败，请检查步骤日志");
      setPassword("");
      setPassphrase("");
      setPrivateKey("");
      if (res.ok) {
        if (!upgrading) onClearUninstallAgent?.();
        onDeployedOrUninstalled();
      }
    } catch (err) {
      setResultOk(false);
      setResultError(err instanceof Error ? err.message : "SSH 请求失败");
    } finally {
      setSubmitting(false);
    }
  }

  async function handleSavedDeviceUpgrade() {
    if (!upgrade || !savedSsh) return;
    setSubmitting(true);
    setSteps([]);
    setResultOk(null);
    setResultError(null);
    try {
      const res = await apiFetch<SshUninstallResponse>("/api/v1/agents/ssh-upgrade", {
        method: "POST",
        body: JSON.stringify({
          agentId: upgrade.id,
          release: upgrade.release,
          sshDeviceId: savedSsh.id,
        }),
      });
      setSteps(res.steps ?? []);
      setResultOk(res.ok);
      setResultError(res.ok ? null : res.error ?? "SSH 升级失败，请检查步骤日志");
      if (res.ok) onDeployedOrUninstalled();
    } catch (err) {
      setResultOk(false);
      setResultError(err instanceof Error ? err.message : "SSH 升级请求失败");
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="min-w-0 rounded-xl border border-slate-200 bg-white p-4 shadow-sm dark:border-slate-800 dark:bg-slate-900">
      <div className="mb-3 flex flex-wrap items-start justify-between gap-2">
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2">
            <Terminal className="h-4 w-4 shrink-0 text-cyan-600 dark:text-cyan-400" />
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              {panelMode === "deploy"
                ? "SSH 在线部署 Agent"
                : upgrading?"SSH 升级 Agent":"SSH 远程卸载 Agent"}
            </h3>
          </div>
          <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
            {panelMode === "deploy"
              ? "统一 Agent 默认采集主机指标并发现服务。日志需逐个确认，网络采集需在节点中开启。旧服务会保留，请避免重复采集。"
              : upgrading?"核验节点身份和安装包后保留配置、替换程序。Linux 自动重启服务，macOS 需手动重启。":"按采集模式单独卸载服务、配置和二进制，可同步吊销关联 Agent 的 Token。"}
          </p>
        </div>

        <button
          type="button"
          onClick={() => {
            if (submitting) return;
            const next = panelMode === "deploy" ? "uninstall" : "deploy";
            setPanelMode(next);
            setSteps([]);
            setResultOk(null);
            setResultError(null);
            if (next === "deploy") onClearUninstallAgent?.();
          }}
          className="inline-flex shrink-0 items-center gap-1 rounded-lg border border-slate-200 bg-slate-50 px-2.5 py-1.5 text-xs font-medium text-slate-700 transition hover:bg-slate-100 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700"
        >
          {panelMode === "deploy" ? (
            <>
              <Trash2 className="h-3.5 w-3.5 text-rose-500" />
              <span>SSH 远程卸载</span>
            </>
          ) : (
            <span>返回在线部署</span>
          )}
        </button>
      </div>

      <div className="mb-3 flex items-center gap-2 rounded-lg border border-cyan-300 bg-cyan-50 px-3 py-2 text-xs text-cyan-800 dark:border-cyan-800/80 dark:bg-cyan-950/60 dark:text-cyan-300">
        <ShieldCheck className="h-4 w-4 shrink-0 text-cyan-600 dark:text-cyan-400" />
        <span className="min-w-0">
          安全声明：SSH 密码 / 私钥<strong>仅在当次请求内存中一次性执行，绝不落库、不写磁盘、不写入审计日志</strong>。
        </span>
      </div>

      <form
        onSubmit={panelMode === "deploy" ? handleDeploy : e => {
          e.preventDefault();
          if (host.trim() && !submitting) setConfirmUninstall(true);
        }}
        className="min-w-0 space-y-3"
      >
        {panelMode === "deploy" ? (
          <div className="grid min-w-0 gap-3 sm:grid-cols-2">
            <div className="min-w-0">
              <label className="mb-1 block text-xs font-medium text-slate-600 dark:text-slate-400">
                Agent 名称
              </label>
              <Input
                size="md"
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="如 prod-app-sniff"
                required
              />
            </div>
            <div className="min-w-0">
              <div className="mb-1 flex items-center">
                <label className="text-xs font-medium text-slate-600 dark:text-slate-400">
                  采集模式
                </label>
                <TermTooltip termKey="agent_modes" />
              </div>
              <Select<DeploySelection>
                size="md"
                ariaLabel="SSH 部署采集模式"
                value={mode}
                onChange={setMode}
                options={DEPLOY_OPTIONS}
              />
            </div>
          </div>
        ) : upgrading ? (
          <div className="space-y-3">
            <p className="break-all text-sm font-medium">{upgradeTarget?.name} · {upgradeTarget?.mode} · {upgradeTarget?.version} → {upgrade?.release}</p>
            {savedSsh && (
              <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-emerald-300 bg-emerald-50/80 px-3 py-2.5 text-xs text-emerald-900 dark:border-emerald-800 dark:bg-emerald-950/50 dark:text-emerald-200">
                <div className="min-w-0">
                  <div className="font-medium">已匹配主机设备凭据：{savedSsh.name}</div>
                  <div className="mt-0.5 text-emerald-700 dark:text-emerald-300">
                    {savedSsh.username}@{savedSsh.host}:{savedSsh.port} · 无需重新输入密码，自动识别原安装路径并保留权限与抓包能力
                  </div>
                </div>
                <button
                  type="button"
                  disabled={submitting || resultOk === true}
                  onClick={() => setConfirmSavedUpgrade(true)}
                  className="inline-flex h-8 shrink-0 items-center gap-1.5 rounded-lg bg-emerald-600 px-3 text-xs font-medium text-white hover:bg-emerald-500 disabled:cursor-not-allowed disabled:opacity-60"
                >
                  {submitting && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
                  <span>一键直接升级</span>
                </button>
              </div>
            )}
          </div>
        ) : (
          <div className="grid min-w-0 gap-3 sm:grid-cols-2">
            <div>
              <label className="mb-1 block text-xs font-medium text-slate-600 dark:text-slate-400">待卸载的采集服务</label>
              <Select<SshDeployMode> ariaLabel="待卸载的采集服务" value={uninstallMode} onChange={(value) => {
                setUninstallMode(value);
                setUninstallAgentId("");
              }} options={SSH_MODE_OPTIONS} />
            </div>
            <div>
            <label className="mb-1 block text-xs font-medium text-slate-600 dark:text-slate-400">
              同步吊销控制台 Agent（可选）
            </label>
            <Select<string>
              size="md"
              ariaLabel="关联 Agent"
              value={uninstallAgentId}
              onChange={setUninstallAgentId}
              options={activeAgentOptions}
            />
            </div>
          </div>
        )}

        <div className="grid min-w-0 gap-3 sm:grid-cols-12">
          <div className="min-w-0 sm:col-span-6">
            <label className="mb-1 block text-xs font-medium text-slate-600 dark:text-slate-400">
              目标主机 Host
            </label>
            <Input
              size="md"
              value={host}
              onChange={(e) => setHost(e.target.value)}
              placeholder="如 10.0.1.25 或 app.internal"
              required
            />
          </div>
          <div className="min-w-0 sm:col-span-3">
            <label className="mb-1 block text-xs font-medium text-slate-600 dark:text-slate-400">
              SSH 端口
            </label>
            <Input
              size="md"
              type="number"
              min={1}
              max={65535}
              value={port}
              onChange={(e) => setPort(e.target.value)}
              placeholder="22"
              required
            />
          </div>
          <div className="min-w-0 sm:col-span-3">
            <label className="mb-1 block text-xs font-medium text-slate-600 dark:text-slate-400">
              用户名
            </label>
            <Input
              size="md"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              placeholder="root"
              required
            />
          </div>
        </div>

        <div className="grid min-w-0 gap-3 sm:grid-cols-12">
          <div className="min-w-0 sm:col-span-4">
            <label className="mb-1 block text-xs font-medium text-slate-600 dark:text-slate-400">
              认证方式
            </label>
            <Select<AuthType>
              size="md"
              ariaLabel="SSH 认证方式"
              value={authType}
              onChange={setAuthType}
              options={AUTH_TYPE_OPTIONS}
            />
          </div>
          {authType === "password" ? (
            <div className="min-w-0 sm:col-span-8">
              <label className="mb-1 block text-xs font-medium text-slate-600 dark:text-slate-400">
                SSH 密码（仅内存一次性使用）
              </label>
              <Input
                size="md"
                type="password"
                autoComplete="new-password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="输入目标主机 SSH 登录密码"
                required
              />
            </div>
          ) : (
            <div className="min-w-0 sm:col-span-8">
              <label className="mb-1 block text-xs font-medium text-slate-600 dark:text-slate-400">
                私钥口令 Passphrase（如私钥未加密可留空）
              </label>
              <Input
                size="md"
                type="password"
                autoComplete="new-password"
                value={passphrase}
                onChange={(e) => setPassphrase(e.target.value)}
                placeholder="可选"
              />
            </div>
          )}
        </div>

        {authType === "privateKey" && (
          <div>
            <label className="mb-1 block text-xs font-medium text-slate-600 dark:text-slate-400">
              SSH 私钥 PEM（仅内存一次性使用）
            </label>
            <Textarea
              size="sm"
              rows={3}
              value={privateKey}
              onChange={(e) => setPrivateKey(e.target.value)}
              placeholder="-----BEGIN OPENSSH PRIVATE KEY-----"
              className="font-mono"
              required
            />
          </div>
        )}

        {panelMode === "deploy" && (
          <>
            {usesSniff && (
              <div className="grid min-w-0 gap-3 sm:grid-cols-2">
                <div className="min-w-0">
                  <label className="mb-1 block text-xs font-medium text-slate-600 dark:text-slate-400">
                    监听网卡（默认 lo）
                  </label>
                  <Input
                    size="md"
                    value={iface}
                    onChange={(e) => setIface(e.target.value)}
                    placeholder="lo / eth0 / any"
                  />
                </div>
                <div className="min-w-0">
                  <label className="mb-1 block text-xs font-medium text-slate-600 dark:text-slate-400">
                    业务端口（默认 auto 自动发现）
                  </label>
                  <Input
                    size="md"
                    value={ports}
                    onChange={(e) => setPorts(e.target.value)}
                    placeholder="auto 或 8080,8443"
                  />
                </div>
              </div>
            )}
            {(usesProxy || mode === "mirror") && (
              <div className="grid min-w-0 gap-3 sm:grid-cols-2">
                <div className="min-w-0">
                  <label className="mb-1 block text-xs font-medium text-slate-600 dark:text-slate-400">
                    监听地址
                  </label>
                  <Input
                    size="md"
                    value={listen}
                    onChange={(e) => setListen(e.target.value)}
                    placeholder=":18080"
                  />
                </div>
                {usesProxy ? (
                  <div className="min-w-0">
                    <label className="mb-1 block text-xs font-medium text-slate-600 dark:text-slate-400">
                      上游目标地址
                    </label>
                    <Input
                      size="md"
                      value={target}
                      onChange={(e) => setTarget(e.target.value)}
                      placeholder="http://127.0.0.1:8080"
                      required
                    />
                  </div>
                ) : (
                  <div className="min-w-0">
                    <label className="mb-1 block text-xs font-medium text-slate-600 dark:text-slate-400">
                      镜像网卡（可选）
                    </label>
                    <Input
                      size="md"
                      value={iface}
                      onChange={(e) => setIface(e.target.value)}
                      placeholder="eth0"
                    />
                  </div>
                )}
              </div>
            )}

            <div>
              <label className="mb-1 block text-xs font-medium text-slate-600 dark:text-slate-400">
                Ocula 控制台回连地址（目标机可访问的地址）
              </label>
              <Input
                size="md"
                value={serverUrl}
                onChange={(e) => setServerUrl(e.target.value)}
                placeholder="http://10.0.1.10:3000"
                required
              />
            </div>
          </>
        )}

        <div className="flex items-center gap-3 pt-1">
          <button
            type="submit"
            disabled={submitting || (upgrading && (!upgradeTarget || resultOk===true))}
            className={`inline-flex h-9 items-center gap-2 rounded-lg px-4 text-sm font-medium text-white transition-colors disabled:cursor-not-allowed disabled:opacity-60 ${
              panelMode !== "uninstall"
                ? "bg-cyan-600 hover:bg-cyan-500 active:bg-cyan-700 dark:bg-cyan-600 dark:text-white dark:hover:bg-cyan-500"
                : "bg-rose-600 hover:bg-rose-700"
            }`}
          >
            {submitting && <Loader2 className="h-4 w-4 animate-spin" />}
            <span>
              {submitting
                ? panelMode === "deploy"
                  ? "正在通过 SSH 部署..."
                  : upgrading?"正在升级…":"正在通过 SSH 卸载..."
                : panelMode === "deploy"
                  ? mode === "sniff_proxy" ? "部署旁路抓包和反向代理" : "开始 SSH 在线部署"
                  : upgrading?"开始 SSH 升级":"开始 SSH 远程卸载"}
            </span>
          </button>
        </div>
      </form>
      {confirmSavedUpgrade && upgrading && savedSsh && <ConfirmDialog title="使用已纳管主机凭据升级？" target={`${upgradeTarget?.name} · ${savedSsh.username}@${savedSsh.host}:${savedSsh.port} · v${upgrade?.release}`}
        description="将复用「主机设备」已保存的 SSH 凭据，自动识别现有安装路径并保留原配置、文件权限与网络抓包能力后平滑重启服务，失败会自动回滚。"
        confirmLabel="确认升级" onDismiss={()=>setConfirmSavedUpgrade(false)} onConfirm={()=>void handleSavedDeviceUpgrade()}/>}
      {confirmUninstall && upgrading && <ConfirmDialog title="升级此 Agent？" target={upgradeTarget?.name+" · "+host.trim()+" · "+upgrade?.release}
        description="替换所选采集服务的程序，保留配置与凭据。重启期间采集可能短暂中断。"
        confirmLabel="确认升级" onDismiss={()=>setConfirmUninstall(false)} onConfirm={()=>void handleMaintenance()}/>}
      {confirmUninstall && !upgrading && <ConfirmDialog title="远程卸载探针？" target={host.trim()+":"+(Number(port)||22)+" · "+uninstallMode}
        description={"将通过 SSH 卸载该模式的采集服务，清理配置与程序文件。" + (uninstallAgentId
          ? "同时吊销关联探针 "+(agents.find(a=>a.id===uninstallAgentId)?.name ?? uninstallAgentId)+" 的凭据。"
          : "控制台中的探针凭据会保留。")}
        confirmLabel="卸载探针" onDismiss={()=>setConfirmUninstall(false)} onConfirm={()=>void handleMaintenance()}/>}

      {(submitting || steps.length > 0 || resultError) && (
        <div className="mt-4 space-y-2 rounded-lg border border-slate-200 bg-slate-50 p-3 text-xs dark:border-slate-800 dark:bg-slate-950/60">
          <div className="flex items-center justify-between font-medium text-slate-700 dark:text-slate-200">
            <span>执行进度与步骤日志</span>
            {resultOk === true && (
              <span className="text-emerald-600 dark:text-emerald-400">
                {panelMode === "deploy" ? "SSH 安装完成" : upgrading?"程序已替换":"卸载成功"}
              </span>
            )}
            {resultOk === false && (
              <span className="text-rose-600 dark:text-rose-400">执行失败</span>
            )}
          </div>

          {submitting && steps.length === 0 && (
            <div className="flex items-center gap-2 text-slate-600 dark:text-slate-400">
              <Loader2 className="h-3.5 w-3.5 animate-spin text-cyan-600 dark:text-cyan-400" />
              <span>正在建立 SSH 连接并执行远程操作（超时限制 30 秒）...</span>
            </div>
          )}

          {steps.map((s, idx) => (
            <div
              key={`${s.step}-${idx}`}
              className="flex items-start gap-2 rounded-md border border-slate-200/80 bg-white px-2.5 py-2 dark:border-slate-800 dark:bg-slate-900"
            >
              {s.ok ? (
                <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0 text-emerald-500" />
              ) : (
                <XCircle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-rose-500" />
              )}
              <div className="min-w-0 flex-1">
                <div className="font-medium text-slate-800 dark:text-slate-100">
                  {idx + 1}. {s.step}
                </div>
                <div className="mt-0.5 break-all text-slate-600 dark:text-slate-400">
                  {s.message}
                </div>
              </div>
            </div>
          ))}

          {resultError && steps.length === 0 && (
            <div className="text-rose-600 dark:text-rose-400">{resultError}</div>
          )}
        </div>
      )}
    </div>
  );
}
