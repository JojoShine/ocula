"use client";

import { useCallback, useEffect, useState } from "react";
import {
  BookOpen,
  Check,
  ChevronDown,
  ChevronUp,
  Copy,
  Download,
  FileCode2,
  HardDriveDownload,
  Info,
  RefreshCw,
  Terminal,
} from "lucide-react";
import { apiFetch } from "@/lib/ui-types";
import { appPath } from "@/lib/app-path";

export interface AgentPackagesCardProps {
  unified?: boolean;
  windows?: boolean;
  serverUrl?: string;
  token?: string;
}

type GuideMode = "unified" | "sniff" | "proxy" | "mac_proxy" | "windows";

const PLACEHOLDER_TOKEN = "<你的采集器_TOKEN>";
const npcapVersions = ["1.90", "1.89", "1.88"] as const;

function escapeSingleQuote(value: string): string {
  return value.replace(/'/g, "'\\''");
}

function isPlaceholderToken(value: string): boolean {
  const trimmed = value.trim();
  return (
    trimmed.length === 0 ||
    trimmed === PLACEHOLDER_TOKEN ||
    trimmed === "<YOUR_AGENT_TOKEN>" ||
    /^<[^>]+>$/.test(trimmed)
  );
}

interface CommandBlockProps {
  label: string;
  copyLabel?: string;
  hint?: string;
  command: string;
  copyKey: string;
  copiedKey: string | null;
  onCopy: (key: string, text: string) => void;
  tone?: "default" | "danger";
}

function CommandBlock({
  label,
  copyLabel = "复制命令",
  hint,
  command,
  copyKey,
  copiedKey,
  onCopy,
  tone = "default",
}: CommandBlockProps) {
  const isCopied = copiedKey === copyKey;
  return (
    <div className="space-y-1.5">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span
          className={`text-xs font-medium ${
            tone === "danger"
              ? "text-rose-700 dark:text-rose-300"
              : "text-slate-700 dark:text-slate-200"
          }`}
        >
          {label}
        </span>
        <button
          type="button"
          onClick={() => onCopy(copyKey, command)}
          className="inline-flex items-center gap-1 rounded-md border border-slate-300 bg-white px-2 py-0.5 text-[11px] font-medium text-slate-700 transition hover:bg-slate-100 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700"
        >
          {isCopied ? (
            <>
              <Check className="h-3 w-3 text-emerald-500" />
              <span className="text-emerald-600 dark:text-emerald-400">已复制</span>
            </>
          ) : (
            <>
              <Copy className="h-3 w-3" />
              <span>{copyLabel}</span>
            </>
          )}
        </button>
      </div>
      <pre className="overflow-x-auto rounded-lg border border-slate-800 bg-slate-900 px-3 py-2.5 font-mono text-[11.5px] leading-relaxed text-slate-100 dark:border-slate-700/80 dark:bg-slate-950 dark:text-emerald-200">
        <code>{command}</code>
      </pre>
      {hint && (
        <p className="text-[11px] leading-relaxed text-slate-600 dark:text-slate-400">
          {hint}
        </p>
      )}
    </div>
  );
}

interface AgentPackageDTO {
  os: string;
  arch: string;
  label: string;
  filename: string;
  available: boolean;
  sizeBytes: number | null;
  sha256: string | null;
  updatedAt: string | null;
  downloadPath: string;
}

interface AgentPackagesResponse {
  version?:string|null;
  distRoot: string;
  packages: AgentPackageDTO[];
  installScriptPath: string;
}

function formatBytes(bytes: number | null): string {
  if (bytes === null || !Number.isFinite(bytes)) return "—";
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

export function AgentPackagesCard({ serverUrl, token, unified=true, windows=false }: AgentPackagesCardProps = {}) {
  const [data, setData] = useState<AgentPackagesResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [guideOpen, setGuideOpen] = useState(true);
  const [guideMode, setGuideMode] = useState<GuideMode>(windows ? "windows" : unified ? "unified" : "sniff");
  const [events, setEvents] = useState(false);
  const [iis, setIis] = useState(false);
  const [clientOrigin, setClientOrigin] = useState("http://localhost:3000");

  useEffect(() => {
    if (typeof window !== "undefined" && window.location.origin) {
      setClientOrigin(window.location.origin);
    }
  }, []);

  const loadPackages = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      setData(await apiFetch<AgentPackagesResponse>("/api/v1/agents/packages"));
    } catch (err) {
      setError(err instanceof Error ? err.message : "加载安装包列表失败");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadPackages();
  }, [loadPackages]);

  async function handleCopy(key: string, text: string) {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedKey(key);
      setTimeout(() => setCopiedKey((prev) => (prev === key ? null : prev)), 2000);
    } catch {
      setError("复制失败，请手动复制");
    }
  }

  const installScriptPath = data?.installScriptPath ?? appPath("/api/v1/agents/install.sh");
  const effectiveServerUrl = (serverUrl?.trim() || `${clientOrigin}${appPath()}`).replace(/\/+$/, "");
  const isWindows = guideMode === "windows";
  const hasRealToken = !isWindows && !windows && Boolean(token && !isPlaceholderToken(token)) && (unified === (guideMode==="unified"));
  const effectiveToken = hasRealToken ? token!.trim() : PLACEHOLDER_TOKEN;

  const safeServer = escapeSingleQuote(effectiveServerUrl);
  const safeToken = escapeSingleQuote(effectiveToken);

  const step1SniffCmd = [
    "# 可选：校验文件完整性（核对上方卡片中的 SHA-256）",
    "sha256sum ocula-agent-linux-amd64",
    "chmod +x ocula-agent-linux-amd64 && sudo mv ocula-agent-linux-amd64 /usr/local/bin/ocula-agent",
  ].join("\n");

  const step1MacProxyCmd = [
    "# 可选：校验文件完整性（Apple Silicon 示例，Intel 请替换为 darwin-amd64）",
    "shasum -a 256 ocula-agent-darwin-arm64",
    "chmod +x ocula-agent-darwin-arm64",
  ].join("\n");

  const step1ProxyCmd = [
    "# ARM64 请将文件名中的 amd64 替换为 arm64",
    "sha256sum ocula-agent-linux-amd64",
    "sudo install -m 0755 ocula-agent-linux-amd64 /usr/local/bin/ocula-agent-proxy",
  ].join("\n");

  const step2SniffForegroundCmd = `sudo /usr/local/bin/ocula-agent --mode sniff --server '${safeServer}' --token '${safeToken}'`;

  const step2SniffSystemdCmd = [
    "sudo tee /etc/systemd/system/ocula-agent.service >/dev/null <<'EOF'",
    "[Unit]",
    "Description=Ocula Traffic Collector Agent",
    "After=network-online.target",
    "Wants=network-online.target",
    "",
    "[Service]",
    "Type=simple",
    `ExecStart=/usr/local/bin/ocula-agent --mode sniff --server '${safeServer}' --token '${safeToken}' --iface any --ports auto`,
    "Restart=always",
    "RestartSec=5",
    "LimitNOFILE=65536",
    "",
    "[Install]",
    "WantedBy=multi-user.target",
    "EOF",
    "sudo systemctl daemon-reload && sudo systemctl enable --now ocula-agent",
  ].join("\n");

  const proxyBinary = guideMode === "mac_proxy" ? "./ocula-agent-darwin-arm64" : "/usr/local/bin/ocula-agent-proxy";
  const step2ProxyCmd = `${proxyBinary} --mode proxy --listen 127.0.0.1:18080 --target http://127.0.0.1:8080 --server '${safeServer}' --token '${safeToken}'`;

  const step3StatusCmd = [
    "sudo systemctl status ocula-agent",
    "sudo journalctl -u ocula-agent -f",
  ].join("\n");

  const step3UninstallCmd =
    "sudo systemctl disable --now ocula-agent && sudo rm -f /etc/systemd/system/ocula-agent.service /usr/local/bin/ocula-agent";

  const step3ProxyUninstallCmd = guideMode === "mac_proxy" ? "rm -i ./ocula-agent-darwin-arm64" : "sudo rm -f /usr/local/bin/ocula-agent-proxy";

  return (
    <div className="rounded-xl border border-slate-200 bg-white p-4 shadow-sm dark:border-slate-800 dark:bg-slate-900">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0 flex-1">
          <div className="flex items-center gap-2">
            <HardDriveDownload className="h-4 w-4 text-cyan-600 dark:text-cyan-400" />
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">Agent 安装包下载中心{data?.version && " · Linux / macOS v"+data.version}</h3>
          </div>
          <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
            采集器二进制随 Ocula 控制台内置托管（目录可通过{" "}
            <code className="rounded bg-slate-100 px-1 py-0.5 font-mono text-[11px] text-slate-700 dark:bg-slate-800 dark:text-slate-300">OCULA_AGENT_DIST_DIR</code>{" "}
            配置），支持内网/离线机器直接浏览器下载后上传运行，无需外网。
          </p>
        </div>
        <div className="flex shrink-0 items-center gap-2">
          <button type="button" onClick={() => void loadPackages()} disabled={loading} className="inline-flex h-8 items-center gap-1.5 rounded-lg border border-slate-200 bg-slate-50 px-2.5 text-xs font-medium text-slate-700 hover:bg-slate-100 disabled:opacity-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700">
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
            <span>刷新</span>
          </button>
          {!isWindows && <a href={installScriptPath+"?template=1&mode="+(guideMode==="unified"?"unified":"sniff")+"&server="+encodeURIComponent(effectiveServerUrl)} download="ocula-agent-install.sh" className="inline-flex h-8 items-center gap-1.5 rounded-lg border border-cyan-300 bg-cyan-50 px-3 text-xs font-medium text-cyan-800 hover:bg-cyan-100 dark:border-cyan-800 dark:bg-cyan-950/60 dark:text-cyan-200 dark:hover:bg-cyan-900/60">
            <FileCode2 className="h-3.5 w-3.5" />
            <span>下载 Linux {guideMode==="unified"?"统一 Agent":"旁路"} 安装脚本</span>
          </a>}
        </div>
      </div>

      {error && (
        <div className="mt-3 rounded-lg border border-rose-300 bg-rose-50 px-3 py-2 text-xs text-rose-700 dark:border-rose-800 dark:bg-rose-950/60 dark:text-rose-300">{error}</div>
      )}

      <div className="mt-3.5 grid gap-3 md:grid-cols-2">
        {(data?.packages ?? []).map((pkg) => {
          const key = `${pkg.os}/${pkg.arch}`;
          const isCopied = copiedKey === key;
          return (
            <div key={key} className={`${pkg.os === "windows" ? "md:col-span-2" : ""} flex flex-col justify-between gap-2.5 rounded-lg border border-slate-200 bg-slate-50/70 p-3 dark:border-slate-800 dark:bg-slate-950/60`}>
              <div className="flex items-start justify-between gap-2">
                <div className="min-w-0">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="text-xs font-semibold text-slate-900 dark:text-slate-100">{pkg.label}</span>
                    <span className="rounded bg-slate-200/80 px-1.5 py-0.5 font-mono text-[10px] text-slate-600 dark:bg-slate-800 dark:text-slate-400">{key}</span>
                  </div>
                  <div className="mt-1 flex items-center gap-2 text-[11px] text-slate-500 dark:text-slate-400">
                    <span className="font-mono">{pkg.filename}</span>
                    <span>·</span>
                    <span className="tabular-nums font-medium text-slate-700 dark:text-slate-300">{formatBytes(pkg.sizeBytes)}</span>
                  </div>
                </div>
                <span className={`shrink-0 rounded-full px-2 py-0.5 text-[11px] font-medium ${pkg.available ? "bg-emerald-100 text-emerald-800 dark:bg-emerald-950/70 dark:text-emerald-300" : "bg-slate-200 text-slate-600 dark:bg-slate-800 dark:text-slate-400"}`}>
                  {pkg.available ? "已就绪" : "未构建"}
                </span>
              </div>
              {pkg.os === "windows" && (
                <p className="text-xs leading-5 text-slate-600 dark:text-slate-300">
                  未签名试用版，尚未实机验证。默认采集主机指标，可选深度盘点、IIS 访问日志、Windows 事件和进程哈希。
                  请在「部署与维护」为本机生成 Windows 安装码，按下方指引安装。
                </p>
              )}
              <div className="flex flex-wrap items-center justify-between gap-2 border-t border-slate-200/80 pt-2 dark:border-slate-800">
                {pkg.sha256 ? (
                  <button type="button" onClick={() => void handleCopy(key, pkg.sha256!)} title={`点击复制完整 SHA-256：${pkg.sha256}`} className="inline-flex items-center gap-1.5 rounded bg-white px-2 py-1 font-mono text-[11px] text-slate-600 ring-1 ring-slate-200 hover:text-slate-900 dark:bg-slate-900 dark:text-slate-300 dark:ring-slate-700 dark:hover:text-white">
                    <span>SHA-256: {pkg.sha256.slice(0, 16)}…</span>
                    {isCopied ? <Check className="h-3 w-3 text-emerald-500" /> : <Copy className="h-3 w-3" />}
                  </button>
                ) : (
                  <span className="font-mono text-[11px] text-slate-400 dark:text-slate-500">SHA-256: 暂无校验值</span>
                )}
                {pkg.available ? (
                  <a href={pkg.downloadPath} download={pkg.filename}
                    onClick={pkg.os === "windows" ? () => { setGuideMode("windows"); setGuideOpen(true); } : undefined}
                    className="inline-flex items-center gap-1.5 rounded-md bg-cyan-600 px-2.5 py-1 text-xs font-medium text-white transition-colors hover:bg-cyan-500 active:bg-cyan-700 dark:bg-cyan-600 dark:text-white dark:hover:bg-cyan-500">
                    <Download className="h-3.5 w-3.5" />
                    <span>{pkg.os === "windows" ? (pkg.filename.endsWith(".exe") ? "下载 Windows 一键安装 EXE" : "下载 Windows ZIP") : "下载二进制"}</span>
                  </a>
                ) : (
                  <span className="inline-flex cursor-not-allowed items-center gap-1.5 rounded-md bg-slate-200 px-2.5 py-1 text-xs font-medium text-slate-500 dark:bg-slate-800 dark:text-slate-500">
                    <Download className="h-3.5 w-3.5" />
                    <span>下载二进制</span>
                  </span>
                )}
              </div>
            </div>
          );
        })}
      </div>

      <section className="mt-3 space-y-2 rounded-lg border border-slate-200 bg-slate-50/70 p-3 text-xs leading-5 text-slate-600 dark:border-slate-800 dark:bg-slate-950/60 dark:text-slate-300">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h4 className="font-semibold text-slate-900 dark:text-slate-100">Windows HTTP 旁路 · Npcap 驱动（可选）</h4>
          <a href="https://npcap.com/dist/" target="_blank" rel="noopener noreferrer" className="text-cyan-700 underline dark:text-cyan-300">全部官方版本</a>
        </div>
        <p>主机监控、事件和 IIS 日志无需安装。以下 EXE 从 Npcap 官网下载，内网服务器可按组织规定离线转入。历史版本仅用于兼容性排查。</p>
        <div className="flex flex-wrap items-center gap-2">
          {npcapVersions.map((version, index) => (
            <a key={version} href={`https://npcap.com/dist/npcap-${version}.exe`} target="_blank" rel="noopener noreferrer"
              className={`inline-flex items-center gap-1.5 rounded-md px-2.5 py-1 font-medium ${index === 0
                ? "bg-cyan-700 text-white hover:bg-cyan-600"
                : "border border-slate-300 bg-white hover:bg-slate-100 dark:border-slate-700 dark:bg-slate-900 dark:hover:bg-slate-800"}`}>
              <Download className="h-3.5 w-3.5" />Npcap {version}{index === 0 ? "（推荐）" : ""}
            </a>
          ))}
        </div>
        <details>
          <summary className="cursor-pointer font-medium text-cyan-700 dark:text-cyan-300">安装、网卡配置与验证</summary>
          <div className="mt-2 space-y-2">
            <p>1. Windows Server 2016 x64 可选 1.90。核验 EXE 数字签名后以管理员身份运行。Ocula 无需 WinPcap 兼容模式。若启用「仅限管理员」，低权限服务无法直接抓包。请遵循主机安全策略，权限受限时可改用 IIS 日志。</p>
            <p>2. 在 PowerShell 查看驱动和网卡，找到承载业务明文 HTTP 的以太网卡。</p>
            <CommandBlock label="检查驱动和网卡" copyKey="npcap-adapter" copiedKey={copiedKey} onCopy={handleCopy}
              command={"sc.exe query npcap\nGet-NetAdapter | Format-List Name, Status, InterfaceGuid"} />
            <p>3. 在 <code className="break-all">%ProgramFiles%\OculaWindows\config.json</code> 中合并下方字段，保留原配置。替换示例网卡 GUID（保留一对花括号）和获授权的端口。旁路无法解密 HTTPS。</p>
            <CommandBlock label="仅合并 capture 字段" copyLabel="复制示例" copyKey="npcap-config" copiedKey={copiedKey} onCopy={handleCopy}
              command={JSON.stringify({capture:{adapter:"{00000000-1111-2222-3333-444444444444}",ports:[80]}}, null, 2)} />
            <p>4. 用管理员 PowerShell 重启探针。等下一次心跳后，在「节点与健康 → 采集设置」勾选「HTTP 旁路采集」并保存，确认状态为「采集中」。</p>
            <CommandBlock label="重启探针" copyKey="npcap-restart" copiedKey={copiedKey} onCopy={handleCopy} command="Restart-Service OculaWindows" />
            <p>用于 Ocula 时，免费版通常限 5 台。批量部署前请核对
              <a href="https://npcap.com/oem/" target="_blank" rel="noopener noreferrer" className="underline">官方许可</a>。
              <a href="https://npcap.com/guide/npcap-users-guide.html" target="_blank" rel="noopener noreferrer" className="underline">查看安装选项</a>
            </p>
          </div>
        </details>
      </section>

      <div className="mt-4 overflow-hidden rounded-xl border border-slate-200 bg-slate-50/80 dark:border-slate-800 dark:bg-slate-950/60">
        <button
          type="button"
          onClick={() => setGuideOpen((prev) => !prev)}
          aria-expanded={guideOpen}
          className="flex w-full items-center justify-between gap-3 px-4 py-3 text-left transition hover:bg-slate-100/80 dark:hover:bg-slate-900/70"
        >
          <div className="flex min-w-0 items-center gap-2.5">
            <BookOpen className="h-4 w-4 shrink-0 text-cyan-600 dark:text-cyan-400" />
            <div className="min-w-0">
              <div className="flex flex-wrap items-center gap-2">
                <span className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                  下载后如何使用（离线部署 3 步走）
                </span>
                <span
                  className={`rounded-full px-2 py-0.5 text-[10.5px] font-medium ${
                    hasRealToken
                      ? "bg-emerald-100 text-emerald-800 dark:bg-emerald-950/70 dark:text-emerald-300"
                      : "bg-amber-100 text-amber-800 dark:bg-amber-950/70 dark:text-amber-300"
                  }`}
                >
                  {isWindows ? "安装码或旧版 Token" : hasRealToken ? "已自动填入专属 Token" : "当前使用占位 Token"}
                </span>
              </div>
              <p className="mt-0.5 text-[11px] text-slate-600 dark:text-slate-400">
                {isWindows ? "Windows Server x64 需要能通过 HTTPS 访问控制台 " : "支持内网 / 离线机器上传二进制后零外网启动，命令已自动带入当前服务端回连地址 "}
                <code className="rounded bg-slate-200/80 px-1 py-0.5 font-mono text-[10.5px] text-slate-800 dark:bg-slate-800 dark:text-slate-200">
                  {effectiveServerUrl}
                </code>
              </p>
            </div>
          </div>
          <span className="inline-flex shrink-0 items-center gap-1 text-xs font-medium text-slate-600 dark:text-slate-300">
            <span>{guideOpen ? "收起" : "展开"}</span>
            {guideOpen ? <ChevronUp className="h-4 w-4" /> : <ChevronDown className="h-4 w-4" />}
          </span>
        </button>

        {guideOpen && (
          <div className="space-y-4 border-t border-slate-200 px-4 py-4 dark:border-slate-800">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div
                role="tablist"
                aria-label="部署运行模式切换"
                className="inline-flex flex-wrap rounded-lg border border-slate-200 bg-white p-0.5 dark:border-slate-700 dark:bg-slate-900"
              >
                <button
                  type="button"
                  role="tab"
                  aria-selected={guideMode === "unified"}
                  onClick={() => setGuideMode("unified")}
                  className={`rounded-md px-3 py-1.5 text-xs font-medium transition ${
                    guideMode === "unified"
                      ? "bg-cyan-600 text-white shadow-sm hover:bg-cyan-500 dark:bg-cyan-600 dark:text-white dark:hover:bg-cyan-500"
                      : "text-slate-700 hover:bg-slate-100 dark:text-slate-300 dark:hover:bg-slate-800"
                  }`}
                >
                  Linux 统一 Agent（推荐）
                </button>
                <button
                  type="button"
                  role="tab"
                  aria-selected={isWindows}
                  onClick={() => setGuideMode("windows")}
                  className={`rounded-md px-3 py-1.5 text-xs font-medium transition ${isWindows ? "bg-cyan-600 text-white shadow-sm hover:bg-cyan-500" : "text-slate-700 hover:bg-slate-100 dark:text-slate-300 dark:hover:bg-slate-800"}`}
                >
                  Windows 统一探针
                </button>
                <button
                  type="button"
                  role="tab"
                  aria-selected={guideMode === "sniff"}
                  onClick={() => setGuideMode("sniff")}
                  className={`rounded-md px-3 py-1.5 text-xs font-medium transition ${
                    guideMode === "sniff"
                      ? "bg-cyan-600 text-white shadow-sm hover:bg-cyan-500 dark:bg-cyan-600 dark:text-white dark:hover:bg-cyan-500"
                      : "text-slate-700 hover:bg-slate-100 dark:text-slate-300 dark:hover:bg-slate-800"
                  }`}
                >
                  Linux 旁路抓包
                </button>
                <button
                  type="button"
                  role="tab"
                  aria-selected={guideMode === "proxy"}
                  onClick={() => setGuideMode("proxy")}
                  className={`rounded-md px-3 py-1.5 text-xs font-medium transition ${
                    guideMode === "proxy"
                      ? "bg-cyan-600 text-white shadow-sm hover:bg-cyan-500 dark:bg-cyan-600 dark:text-white dark:hover:bg-cyan-500"
                      : "text-slate-700 hover:bg-slate-100 dark:text-slate-300 dark:hover:bg-slate-800"
                  }`}
                >
                  Linux 反向代理
                </button>
                <button
                  type="button"
                  role="tab"
                  aria-selected={guideMode === "mac_proxy"}
                  onClick={() => setGuideMode("mac_proxy")}
                  className={`rounded-md px-3 py-1.5 text-xs font-medium transition ${guideMode === "mac_proxy" ? "bg-cyan-600 text-white shadow-sm hover:bg-cyan-500 dark:bg-cyan-600 dark:text-white" : "text-slate-700 hover:bg-slate-100 dark:text-slate-300 dark:hover:bg-slate-800"}`}
                >
                  macOS 本地反向代理
                </button>
              </div>
              <span className="inline-flex items-center gap-1 text-[11px] text-slate-500 dark:text-slate-400">
                <Terminal className="h-3.5 w-3.5 text-cyan-600 dark:text-cyan-400" />
                <span>{isWindows ? "管理员授权 · 只读采集" : guideMode==="unified" ? "单服务 · 单凭据 · 统一心跳" : guideMode === "sniff" ? "无需改动业务或 Nginx 配置" : guideMode === "proxy" ? "可和 Linux 旁路服务同机运行" : "前台启动，无需 root 权限"}</span>
              </span>
            </div>

            {isWindows ? <div className="min-w-0 space-y-4 text-xs leading-5">
              <section className="space-y-2">
                <h4 className="font-semibold">1. 校验安装包，准备一次性安装码</h4>
                <p>将 EXE 传到 Windows 服务器，核对文件的 SHA-256 与上方卡片一致。在「部署与维护」为每台主机生成独立的 Windows 安装码，有效期 15 分钟。</p>
                <CommandBlock label="校验 EXE（PowerShell）" copyKey="win-hash" copiedKey={copiedKey} onCopy={handleCopy}
                  command={String.raw`Get-FileHash .\ocula-windows-amd64-setup.exe -Algorithm SHA256`} />
              </section>
              <section className="space-y-2">
                <h4 className="font-semibold">2. 双击 EXE，确认管理员授权</h4>
                <p>粘贴安装码或输入安装码文件的本机绝对路径，地址和证书留空，点击「一键安装」。旧版 Token 仍需填写控制台 HTTPS 地址。保留部署子路径，无需添加 /api/v1。</p>
                {effectiveServerUrl.startsWith("https://") ? (
                  <CommandBlock label="控制台地址" copyLabel="复制地址" copyKey="win-server" copiedKey={copiedKey} onCopy={handleCopy} command={effectiveServerUrl} />
                ) : <p className="text-amber-600 dark:text-amber-300">当前页面使用 HTTP，请填写服务器可访问的 HTTPS 地址。</p>}
                <p>默认只采集主机指标。需要日志时，在安装窗口填写 IIS 访问日志目录或勾选 Windows 事件摘要。原有节点可在更新时补充控制台提供的 .ocula 信任文件，已有 ca.pem 无需替换。</p>
                <details>
                  <summary className="cursor-pointer text-cyan-700 dark:text-cyan-300">多站点或手动安装（ZIP）</summary>
                  <div className="mt-2 space-y-2">
                    <p><a className="underline" href={appPath("/api/v1/agents/packages/windows")} download="ocula-windows-amd64.zip">下载 ZIP</a>，解压后按包内 README.md 校验。勾选所需日志，将配置复制到解压目录的 <code>config.example.json</code>，私有 CA 另存为同目录的 <code>ca.pem</code>。</p>
                    <div className="flex flex-wrap gap-x-5 gap-y-1">
                      <label className="flex items-center gap-2"><input type="checkbox" checked={iis} onChange={e => setIis(e.target.checked)} />IIS 访问日志</label>
                      <label className="flex items-center gap-2"><input type="checkbox" checked={events} onChange={e => setEvents(e.target.checked)} />Windows 事件日志</label>
                    </div>
                    <CommandBlock label="config.example.json" copyLabel="复制配置" copyKey={`win-config-${iis}-${events}`} copiedKey={copiedKey} onCopy={handleCopy}
                      command={JSON.stringify({
                        server: effectiveServerUrl.startsWith("https://") ? effectiveServerUrl : "https://console.example.com" + appPath(),
                        events, iis: iis ? { site1: String.raw`C:\inetpub\logs\LogFiles\W3SVC1` } : {},
                      }, null, 2)} />
                    {!effectiveServerUrl.startsWith("https://") && <p className="text-amber-600 dark:text-amber-300">请将示例地址替换为服务器可访问的控制台 HTTPS 地址，保留部署子路径。</p>}
                    {iis && <p>把 W3SVC1 示例目录改为实际的 IIS W3C 日志目录，保留 JSON 中的双反斜杠。</p>}
                    <CommandBlock label="管理员 PowerShell 安装" copyKey="win-install" copiedKey={copiedKey} onCopy={handleCopy}
                      command={".\\install.ps1\nGet-Service OculaWindows"} />
                  </div>
                </details>
              </section>
              <section className="space-y-2">
                <h4 className="font-semibold">3. 确认上线</h4>
                <p>EXE 会自动验证首次心跳。已安装的机器选择「更新并验证心跳」，保留原配置。上线后到「主机设备」查看指标。CPU 和网速需等第二次采样。安装后的 config.json 含明文 Token，请勿分享。</p>
                <p>按需为服务账号 <code>NT SERVICE\OculaWindows</code> 授予所选日志的读取权限，在「节点与健康 → 采集设置」启用对应模块并保存。</p>
                <p>IIS 访问日志需开启「发现 IIS 站点」和「IIS 访问日志」。在「日志源 → 发现日志」选择 <code>/iis/site1</code>，验证通过后点「开始采集」。默认只采新增记录。</p>
                <p>如需事件摘要，保留「主机指标」并开启「Windows 事件日志」。主机详情显示近 5 分钟的事件摘要。深度盘点包含软件、固件、补丁、进程和 TCP 对端。网络旁路、防火墙与在线升级需要本机单独授权，见安装包 README.md。</p>
              </section>
            </div> : guideMode==="unified" ? <div className="space-y-3 text-xs leading-6">
              <p>1. 在「部署与维护」创建统一 Agent 凭据，校验并上传与 Linux 架构匹配的 0.4.0 或更新版本。</p>
              <CommandBlock label="2. 前台验证（以 amd64 为例）" copyKey="unified" copiedKey={copiedKey}
                onCopy={(k,t)=>void handleCopy(k,t)}
                command={`chmod +x ocula-agent-linux-amd64
sudo ./ocula-agent-linux-amd64 --mode unified --server '${safeServer}' --token '${unified?safeToken:PLACEHOLDER_TOKEN}' --iface lo --ports auto`}/>
              <p>3. 在「节点与健康 → 采集设置」调整模块，在「日志源」验证并确认文件。常驻服务请使用统一 Agent 安装脚本或 SSH 部署。</p>
            </div> : <div className="space-y-3.5">
              {/* Step 1 */}
              <div className="rounded-lg border border-slate-200 bg-white p-3.5 dark:border-slate-800 dark:bg-slate-900/90">
                <div className="mb-2.5 flex items-center gap-2">
                  <span className="inline-flex h-5 w-5 shrink-0 items-center justify-center rounded-full bg-cyan-600 text-[11px] font-bold text-white dark:bg-cyan-600 dark:text-white">
                    1
                  </span>
                  <h4 className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                    {guideMode === "mac_proxy" ? "步骤 1：校验下载并添加执行权限" : "步骤 1：上传、校验并安装到系统路径"}
                  </h4>
                </div>
                <CommandBlock
                  label={
                    guideMode === "mac_proxy"
                      ? "校验 macOS 安装包并授权执行"
                      : "校验 Linux 安装包并安装到 /usr/local/bin"
                  }
                  hint={
                    guideMode === "mac_proxy"
                      ? "Apple Silicon 用 darwin-arm64。Intel Mac 请将各步骤中的 darwin-arm64 替换为 darwin-amd64。"
                      : "ARM64 目标机请使用 ocula-agent-linux-arm64。"
                  }
                  command={guideMode === "sniff" ? step1SniffCmd : guideMode === "mac_proxy" ? step1MacProxyCmd : step1ProxyCmd}
                  copyKey={`guide-step1-${guideMode}`}
                  copiedKey={copiedKey}
                  onCopy={(k, t) => void handleCopy(k, t)}
                />
              </div>

              {/* Step 2 */}
              <div className="rounded-lg border border-slate-200 bg-white p-3.5 dark:border-slate-800 dark:bg-slate-900/90">
                <div className="mb-2.5 flex items-center gap-2">
                  <span className="inline-flex h-5 w-5 shrink-0 items-center justify-center rounded-full bg-cyan-600 text-[11px] font-bold text-white dark:bg-cyan-600 dark:text-white">
                    2
                  </span>
                  <h4 className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                    {guideMode === "sniff"
                      ? "步骤 2：前台试跑或注册为 systemd 后台常驻服务"
                      : "步骤 2：启动反向代理并接入流量"}
                  </h4>
                </div>

                {guideMode === "sniff" ? (
                  <div className="space-y-3">
                    <CommandBlock
                      label="方式 A · 前台试跑验证（零改 Nginx，建议首次先跑通确认回连）"
                      hint="提示：若业务端口非默认可追加 --ports 80,8080；如需监听全部网卡可追加 --iface any（按 Ctrl+C 结束试跑）。"
                      command={step2SniffForegroundCmd}
                      copyKey="guide-step2-sniff-fg"
                      copiedKey={copiedKey}
                      onCopy={(k, t) => void handleCopy(k, t)}
                    />
                    <CommandBlock
                      label="方式 B · 写入 systemd 服务并设置开机自启（生产推荐）"
                      hint="执行后自动注册并启动 ocula-agent.service；如需指定特定端口或网卡，可修改 ExecStart 中的 --ports 80,8080 与 --iface any。"
                      command={step2SniffSystemdCmd}
                      copyKey="guide-step2-sniff-systemd"
                      copiedKey={copiedKey}
                      onCopy={(k, t) => void handleCopy(k, t)}
                    />
                  </div>
                ) : (
                  <CommandBlock
                    label={guideMode === "mac_proxy" ? "macOS 前台启动" : "Linux 前台启动"}
                    hint={guideMode === "proxy" ? "将 --target 改为实际后端地址，并将选定请求接入代理监听地址。需要常驻或同机安装两个服务时，可通过上方 SSH 部署。" : "将 --target 改为本地后端地址，并将待验证的请求接入代理监听地址。"}
                    command={step2ProxyCmd}
                    copyKey="guide-step2-proxy"
                    copiedKey={copiedKey}
                    onCopy={(k, t) => void handleCopy(k, t)}
                  />
                )}
              </div>

              {/* Step 3 */}
              <div className="rounded-lg border border-slate-200 bg-white p-3.5 dark:border-slate-800 dark:bg-slate-900/90">
                <div className="mb-2.5 flex items-center gap-2">
                  <span className="inline-flex h-5 w-5 shrink-0 items-center justify-center rounded-full bg-cyan-600 text-[11px] font-bold text-white dark:bg-cyan-600 dark:text-white">
                    3
                  </span>
                  <h4 className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                    步骤 3：确认上线与日常运维 / 卸载
                  </h4>
                </div>
                <p className="mb-3 text-xs text-slate-600 dark:text-slate-400">
                  启动约 3～5 秒后刷新本页下方采集器列表，看到对应节点状态变为{" "}
                  <span className="font-semibold text-emerald-700 dark:text-emerald-300">在线</span>{" "}
                  即表示部署完成。
                </p>

                {guideMode === "sniff" ? (
                  <div className="space-y-3">
                    <CommandBlock
                      label="查看运行状态与实时日志"
                      command={step3StatusCmd}
                      copyKey="guide-step3-status"
                      copiedKey={copiedKey}
                      onCopy={(k, t) => void handleCopy(k, t)}
                    />
                    <CommandBlock
                      label="停止服务并卸载清理"
                      tone="danger"
                      command={step3UninstallCmd}
                      copyKey="guide-step3-uninstall"
                      copiedKey={copiedKey}
                      onCopy={(k, t) => void handleCopy(k, t)}
                    />
                  </div>
                ) : (
                  <CommandBlock
                    label="停止与清理（前台按 Ctrl+C 停止，如需移除二进制执行以下命令）"
                    tone="danger"
                    command={step3ProxyUninstallCmd}
                    copyKey="guide-step3-proxy-uninstall"
                    copiedKey={copiedKey}
                    onCopy={(k, t) => void handleCopy(k, t)}
                  />
                )}
              </div>
            </div>}

            {!isWindows && !hasRealToken && (
              <div className="flex items-start gap-2 rounded-lg border border-amber-300/90 bg-amber-50/90 px-3 py-2.5 text-xs text-amber-900 dark:border-amber-700/70 dark:bg-amber-950/50 dark:text-amber-200">
                <Info className="mt-0.5 h-4 w-4 shrink-0 text-amber-600 dark:text-amber-400" />
                <span>
                  请在「部署与维护」生成与当前模式匹配的专属 Token。
                </span>
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
