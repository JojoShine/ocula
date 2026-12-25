import { versionState } from "./agent-management";
import crypto from "node:crypto";
import fs from "node:fs/promises";
import path from "node:path";
import { Client, type ConnectConfig, type SFTPWrapper } from "ssh2";
import { z } from "zod";
import { appPath } from "./app-path";
import { AgentModeSchema, type AgentMode } from "./protocol";

export const ALLOWED_AGENT_OS = ["linux", "darwin"] as const;
export const ALLOWED_AGENT_ARCH = ["amd64", "arm64"] as const;

export type AgentOs = (typeof ALLOWED_AGENT_OS)[number];
export type AgentArch = (typeof ALLOWED_AGENT_ARCH)[number];

const ALLOWED_OS_SET = new Set<string>(ALLOWED_AGENT_OS);
const ALLOWED_ARCH_SET = new Set<string>(ALLOWED_AGENT_ARCH);

const SHELL_META_RE = /[\s`$;&|<>'"\\(){}*?[\]~!\r\n\0]/;
const TOKEN_RE = /^[A-Za-z0-9_.-]{8,256}$/;
const IFACE_RE = /^[A-Za-z0-9._:@-]{1,32}$/;
const LISTEN_RE = /^[A-Za-z0-9.:_-]{1,64}$/;
const HOST_RE = /^[A-Za-z0-9._:-]{1,253}$/;
const USERNAME_RE = /^[A-Za-z0-9._-]{1,64}$/;

export const SSH_TIMEOUT_MS = 30_000;

export class AgentBinaryError extends Error {
  code: "INVALID_PLATFORM" | "NOT_FOUND";
  status: number;

  constructor(
    code: "INVALID_PLATFORM" | "NOT_FOUND",
    message: string,
    status: number
  ) {
    super(message);
    this.name = "AgentBinaryError";
    this.code = code;
    this.status = status;
  }
}

export interface ResolvedAgentBinary {
  os: AgentOs;
  arch: AgentArch;
  filename: string;
  filePath: string;
  distRoot: string;
}

export interface LoadedAgentBinary extends ResolvedAgentBinary {
  buffer: Buffer;
  size: number;
  sha256: string;
}

export interface AgentPackageInfo {
  os: AgentOs;
  arch: AgentArch;
  label: string;
  filename: string;
  available: boolean;
  sizeBytes: number | null;
  sha256: string | null;
  updatedAt: string | null;
  downloadPath: string;
}

export interface AgentPackagesResult {
  distRoot: string;
  packages: AgentPackageInfo[];
}

const AGENT_PACKAGE_TARGETS: ReadonlyArray<{
  os: AgentOs;
  arch: AgentArch;
  label: string;
}> = [
  { os: "linux", arch: "amd64", label: "Linux x86_64（主流云服务器）" },
  { os: "linux", arch: "arm64", label: "Linux ARM64（鲲鹏/Graviton）" },
  { os: "darwin", arch: "arm64", label: "macOS Apple Silicon" },
  { os: "darwin", arch: "amd64", label: "macOS Intel" },
];

export function resolveAgentDistRoot(baseDir?: string): string {
  const explicit = baseDir?.trim();
  if (explicit) {
    return path.resolve(explicit);
  }
  const envDir = process.env.OCULA_AGENT_DIST_DIR?.trim();
  if (envDir) {
    return path.resolve(envDir);
  }
  return path.resolve(process.cwd(), "..", "agent", "dist");
}

export function resolveAgentBinaryPath(
  os: string,
  arch: string,
  baseDir?: string
): ResolvedAgentBinary {
  if (
    typeof os !== "string" ||
    !ALLOWED_OS_SET.has(os) ||
    os.includes("/") ||
    os.includes("\\") ||
    os.includes("..") ||
    os.includes("\0")
  ) {
    throw new AgentBinaryError(
      "INVALID_PLATFORM",
      `Unsupported target OS. Allowed: ${ALLOWED_AGENT_OS.join(", ")}`,
      400
    );
  }

  if (
    typeof arch !== "string" ||
    !ALLOWED_ARCH_SET.has(arch) ||
    arch.includes("/") ||
    arch.includes("\\") ||
    arch.includes("..") ||
    arch.includes("\0")
  ) {
    throw new AgentBinaryError(
      "INVALID_PLATFORM",
      `Unsupported target arch. Allowed: ${ALLOWED_AGENT_ARCH.join(", ")}`,
      400
    );
  }

  const distRoot = resolveAgentDistRoot(baseDir);
  const filename = `ocula-agent-${os}-${arch}`;
  const filePath = path.resolve(distRoot, filename);

  if (
    path.dirname(filePath) !== distRoot ||
    !filePath.startsWith(distRoot + path.sep)
  ) {
    throw new AgentBinaryError(
      "INVALID_PLATFORM",
      "Resolved binary path escapes dist directory",
      400
    );
  }

  return {
    os: os as AgentOs,
    arch: arch as AgentArch,
    filename,
    filePath,
    distRoot,
  };
}

async function readChecksumsMap(distRoot: string): Promise<Map<string, string>> {
  const map = new Map<string, string>();
  try {
    const content = await fs.readFile(path.join(distRoot, "checksums.sha256"), "utf8");
    for (const rawLine of content.split(/\r?\n/)) {
      const line = rawLine.trim();
      if (!line || line.startsWith("#")) continue;
      const match = /^([a-fA-F0-9]{64})\s+\*?(.+)$/.exec(line);
      if (!match) continue;
      const hash = match[1].toLowerCase();
      const file = path.basename(match[2].trim());
      if (file) {
        map.set(file, hash);
      }
    }
  } catch {
    // Missing or unreadable checksums.sha256; fall back to computing SHA-256 directly
  }
  return map;
}

export async function releaseVersion(baseDir?:string) {
  try {
    const v=(await fs.readFile(path.join(resolveAgentDistRoot(baseDir),"version.txt"),"utf8")).trim();
    return /^\d{1,8}\.\d{1,8}\.\d{1,8}$/.test(v)?v:null;
  } catch (e) {
    if (e instanceof Error && "code" in e && e.code==="ENOENT") return null;
    throw e;
  }
}

export async function listAgentPackages(
  baseDir?: string
): Promise<AgentPackagesResult> {
  const distRoot = resolveAgentDistRoot(baseDir);
  const checksumMap = await readChecksumsMap(distRoot);

  const packages = await Promise.all(
    AGENT_PACKAGE_TARGETS.map(async (target): Promise<AgentPackageInfo> => {
      const resolved = resolveAgentBinaryPath(target.os, target.arch, distRoot);
      const downloadPath = appPath(`/api/v1/agents/download/${target.os}/${target.arch}`);

      try {
        const stat = await fs.stat(resolved.filePath);
        if (!stat.isFile()) {
          return {
            os: target.os,
            arch: target.arch,
            label: target.label,
            filename: resolved.filename,
            available: false,
            sizeBytes: null,
            sha256: null,
            updatedAt: null,
            downloadPath,
          };
        }

        let sha256 = checksumMap.get(resolved.filename) ?? null;
        if (!sha256) {
          const buf = await fs.readFile(resolved.filePath);
          sha256 = crypto.createHash("sha256").update(buf).digest("hex");
        }

        return {
          os: target.os,
          arch: target.arch,
          label: target.label,
          filename: resolved.filename,
          available: true,
          sizeBytes: stat.size,
          sha256,
          updatedAt: stat.mtime.toISOString(),
          downloadPath,
        };
      } catch {
        return {
          os: target.os,
          arch: target.arch,
          label: target.label,
          filename: resolved.filename,
          available: false,
          sizeBytes: null,
          sha256: null,
          updatedAt: null,
          downloadPath,
        };
      }
    })
  );

  return { distRoot, packages };
}

export async function readAgentBinary(
  os: string,
  arch: string,
  baseDir?: string
): Promise<LoadedAgentBinary> {
  const resolved = resolveAgentBinaryPath(os, arch, baseDir);
  try {
    const buffer = await fs.readFile(resolved.filePath);
    const sha256 = crypto.createHash("sha256").update(buffer).digest("hex");
    return {
      ...resolved,
      buffer,
      size: buffer.length,
      sha256,
    };
  } catch (err) {
    const code =
      err && typeof err === "object" && "code" in err
        ? String((err as { code?: unknown }).code)
        : "";
    if (code === "ENOENT") {
      throw new AgentBinaryError(
        "NOT_FOUND",
        `Agent binary ${resolved.filename} not found. Run the multi-platform build script in agent/ first.`,
        404
      );
    }
    throw err;
  }
}

function validateHttpUrl(value: string, fieldName: string): string {
  const trimmed = value.trim();
  if (!trimmed || SHELL_META_RE.test(trimmed)) {
    throw new Error(`${fieldName} contains disallowed characters`);
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error(`${fieldName} must be a valid http(s) URL`);
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error(`${fieldName} must use http or https protocol`);
  }
  if (parsed.username || parsed.password) {
    throw new Error(`${fieldName} must not embed credentials`);
  }
  return trimmed.replace(/\/+$/, "");
}

function isValidPortsValue(value: string): boolean {
  const trimmed = value.trim();
  if (trimmed === "auto") return true;
  if (!trimmed || SHELL_META_RE.test(trimmed)) return false;
  const parts = trimmed.split(",");
  if (parts.length === 0 || parts.length > 32) return false;
  return parts.every((p) => {
    if (!/^\d{1,5}$/.test(p)) return false;
    const n = Number(p);
    return Number.isInteger(n) && n >= 1 && n <= 65535;
  });
}

const SafeHttpUrlSchema = z
  .string()
  .trim()
  .min(1)
  .max(512)
  .superRefine((val, ctx) => {
    try {
      validateHttpUrl(val, "URL");
    } catch (err) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        message: err instanceof Error ? err.message : "Invalid URL",
      });
    }
  })
  .transform((val) => val.replace(/\/+$/, ""));

const SafeTokenSchema = z
  .string()
  .trim()
  .refine((v) => TOKEN_RE.test(v) && !SHELL_META_RE.test(v), {
    message: "Invalid agent token format",
  });

const SafeIfaceSchema = z
  .string()
  .trim()
  .refine((v) => IFACE_RE.test(v) && !SHELL_META_RE.test(v) && !v.startsWith("-"), {
    message: "Invalid network interface name",
  });

const SafePortsSchema = z
  .string()
  .trim()
  .refine((v) => isValidPortsValue(v), {
    message: 'ports must be "auto" or comma-separated TCP ports (1-65535)',
  });

const SafeListenSchema = z
  .string()
  .trim()
  .refine((v) => LISTEN_RE.test(v) && !SHELL_META_RE.test(v) && !v.startsWith("-"), {
    message: "Invalid listen address",
  });

const SafeHostSchema = z
  .string()
  .trim()
  .min(1, "host is required")
  .max(253)
  .refine((v) => HOST_RE.test(v) && !SHELL_META_RE.test(v) && !v.startsWith("-"), {
    message: "Invalid host format",
  });

const SafeUsernameSchema = z
  .string()
  .trim()
  .min(1, "username is required")
  .max(64)
  .refine((v) => USERNAME_RE.test(v) && !SHELL_META_RE.test(v) && !v.startsWith("-"), {
    message: "Invalid username format",
  });

export const InstallScriptParamsSchema = z.object({
  serverUrl: SafeHttpUrlSchema,
  token: SafeTokenSchema,
  mode: AgentModeSchema.default("sniff"),
  iface: SafeIfaceSchema.optional(),
  ports: SafePortsSchema.optional(),
  listen: SafeListenSchema.optional(),
  target: SafeHttpUrlSchema.optional(),
});

export type InstallScriptParams = z.input<typeof InstallScriptParamsSchema>;
export type ParsedInstallScriptParams = z.output<typeof InstallScriptParamsSchema>;

export function buildAgentConfigObject(params: ParsedInstallScriptParams): Record<string, unknown> {
  const cfg: Record<string, unknown> = {
    mode: params.mode,
    server: params.serverUrl,
    token: params.token,
    includeEphemeralRaw: params.mode !== "logs",
  };

  if (params.mode === "sniff" || params.mode === "unified") {
    cfg.iface = params.iface || "lo";
    cfg.ports = params.ports || "auto";
  } else if (params.mode === "mirror") {
    if (params.iface) cfg.iface = params.iface;
    cfg.listen = params.listen || ":18080";
  } else if (params.mode === "proxy") {
    cfg.listen = params.listen || ":18080";
    if (params.target) cfg.target = params.target;
  }

  return cfg;
}

export function getSshAgentService(mode: AgentMode) {
  const suffix = mode === "proxy" || mode === "mirror" || mode === "logs" || mode === "unified" ? `-${mode}` : "";
  const name = `ocula-agent${suffix}`;
  return { name, binary: `/usr/local/bin/${name}`, config: `/etc/ocula/agent${suffix}.json` };
}

export function renderSystemdUnit(mode: AgentMode, service = getSshAgentService(mode)): string {
  const capLines =
    mode === "sniff" || mode === "mirror"
      ? [
          "AmbientCapabilities=CAP_NET_RAW CAP_NET_ADMIN",
          "CapabilityBoundingSet=CAP_NET_RAW CAP_NET_ADMIN",
        ]
      : [];

  return [
    "[Unit]",
    "Description=Ocula API Security Capture Agent",
    "After=network-online.target",
    "Wants=network-online.target",
    "",
    "[Service]",
    "Type=simple",
    `ExecStart=${service.binary} --config ${service.config}`,
    "Restart=always",
    "RestartSec=3",
    ...capLines,
    ...(mode === "logs" || mode === "unified" ? [
      "ProtectSystem=strict",
      "ProtectHome=read-only",
      "PrivateDevices=true",
      `CapabilityBoundingSet=CAP_DAC_READ_SEARCH${mode==="unified"?" CAP_NET_RAW":""}`,
      `StateDirectory=${service.name}`,
      "StateDirectoryMode=0700",
    ] : []),
    "NoNewPrivileges=true",
    "",
    "[Install]",
    "WantedBy=multi-user.target",
    "",
  ].join("\n");
}

export function renderInstallScript(input: InstallScriptParams, promptToken=false): string {
  const parsed = InstallScriptParamsSchema.parse(input);
  const service = getSshAgentService(parsed.mode);
  const unitFile = `/etc/systemd/system/${service.name}.service`;
  const configJson = JSON.stringify(buildAgentConfigObject(parsed), null, 2);
  const prompt=promptToken ? `read -r -s -p "Ocula Agent Token: " OCULA_TOKEN </dev/tty
echo
if ! [[ "$OCULA_TOKEN" =~ ^[a-zA-Z0-9_.-]{8,256}$ ]]; then
  echo "Token 格式不正确" >&2
  exit 1
fi` : "";
  const config=promptToken?configJson.replace('  "token": "' + parsed.token + '",',
    `OCULA_CONFIG_EOF
printf '  "token": "%s",\\n' "$OCULA_TOKEN"
cat <<'OCULA_CONFIG_EOF'`):configJson;
  const unitContent = renderSystemdUnit(parsed.mode);

  const sniffNotice =
    parsed.mode === "sniff"
      ? `echo "[Ocula] 已以 sniff 零侵入旁路抓包模式启动（网卡: ${parsed.iface || "lo"}，端口: ${parsed.ports || "auto"}），无需修改任何 Nginx 配置。"`
      : `echo "[Ocula] Agent 已以 ${parsed.mode} 模式完成安装并启动。"`;

  return `#!/usr/bin/env bash
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
  echo "[Ocula] 请使用 root 或 sudo 运行此安装脚本。" >&2
  exit 1
fi

${prompt}
RAW_OS="$(uname -s)"
RAW_ARCH="$(uname -m)"

case "$RAW_OS" in
  Linux)  OS="linux" ;;
  Darwin) OS="darwin" ;;
  *)
    echo "[Ocula] 不支持的操作系统: $RAW_OS" >&2
    exit 1
    ;;
esac

if [ "$OS" = "darwin" ] && { [ '${parsed.mode}' = 'sniff' ] || [ '${parsed.mode}' = 'unified' ]; }; then
  echo "[Ocula] 统一 Agent 和旁路抓包仅支持 Linux。macOS 请使用反向代理。" >&2
  exit 1
fi

case "$RAW_ARCH" in
  x86_64|amd64)  ARCH="amd64" ;;
  aarch64|arm64) ARCH="arm64" ;;
  *)
    echo "[Ocula] 不支持的 CPU 架构: $RAW_ARCH" >&2
    exit 1
    ;;
esac

${parsed.mode==="unified" ? `if [ -e ${service.config} ] || [ -L ${service.config} ]; then
  echo "[Ocula] 已安装统一 Agent，请在节点管理中升级或调整设置。" >&2
  exit 1
fi` : ""}
DOWNLOAD_URL='${parsed.serverUrl}/api/v1/agents/download/'"$OS"'/'"$ARCH"
TMP_BIN="$(mktemp /tmp/ocula-agent.XXXXXX)"
trap 'rm -f "$TMP_BIN"' EXIT

echo "[Ocula] 检测到平台: $OS/$ARCH，正在下载二进制..."
curl -fsSL "$DOWNLOAD_URL" -o "$TMP_BIN"
install -m 0755 "$TMP_BIN" ${service.binary}

mkdir -p /etc/ocula
chmod 0700 /etc/ocula
umask 077
{
cat <<'OCULA_CONFIG_EOF'
${config}
OCULA_CONFIG_EOF
} > ${service.config}
chmod 0600 ${service.config}

if [ "$OS" = "linux" ] && command -v systemctl >/dev/null 2>&1; then
  cat <<'OCULA_SERVICE_EOF' > ${unitFile}
${unitContent}OCULA_SERVICE_EOF
  chmod 0644 ${unitFile}
  systemctl daemon-reload
  systemctl enable --now ${service.name}
  systemctl restart ${service.name}
  STATUS="$(systemctl is-active ${service.name} || true)"
  echo "[Ocula] systemd 服务状态: $STATUS"
  ${sniffNotice}
else
  echo "[Ocula] 二进制与配置已就绪，请运行: ${service.binary} --config ${service.config}"
fi
`;
}

export const SshAuthTypeSchema = z.enum(["password", "privateKey"]);
export type SshAuthType = z.infer<typeof SshAuthTypeSchema>;

const SshConnectionBaseSchema = z.object({
  host: SafeHostSchema,
  port: z.coerce.number().int().min(1).max(65535).default(22),
  username: SafeUsernameSchema.default("root"),
  authType: SshAuthTypeSchema.default("password"),
  password: z.string().max(1024).optional(),
  privateKey: z.string().max(32768).optional(),
  passphrase: z.string().max(1024).optional(),
});

function validateAuthCredentials(
  data: {
    authType: SshAuthType;
    password?: string;
    privateKey?: string;
  },
  ctx: z.RefinementCtx
) {
  if (data.authType === "password") {
    if (!data.password || data.password.length === 0) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ["password"],
        message: "SSH password is required when authType is password",
      });
    }
  } else if (data.authType === "privateKey") {
    if (!data.privateKey || data.privateKey.trim().length === 0) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ["privateKey"],
        message: "SSH private key is required when authType is privateKey",
      });
    }
  }
}

export const SshDeployParamsSchema = SshConnectionBaseSchema.extend({
  serverUrl: SafeHttpUrlSchema,
  token: SafeTokenSchema,
  mode: AgentModeSchema.default("sniff"),
  iface: SafeIfaceSchema.optional(),
  ports: SafePortsSchema.optional(),
  listen: SafeListenSchema.optional(),
  target: SafeHttpUrlSchema.optional(),
  distDir: z.string().optional(),
}).superRefine((data, ctx) => {
  validateAuthCredentials(data, ctx);
  if (data.mode === "proxy" && !data.target) {
    ctx.addIssue({ code: z.ZodIssueCode.custom, path: ["target"], message: "反向代理需要指定上游目标地址" });
  }
});

export type SshDeployParams = z.input<typeof SshDeployParamsSchema>;

export const SshUninstallParamsSchema = SshConnectionBaseSchema.extend({
  mode: AgentModeSchema.default("sniff"),
}).superRefine(
  validateAuthCredentials
);

export type SshUninstallParams = z.input<typeof SshUninstallParamsSchema>;

export function validateSshDeployParams(input: unknown) {
  return SshDeployParamsSchema.safeParse(input);
}

export function validateSshUninstallParams(input: unknown) {
  return SshUninstallParamsSchema.safeParse(input);
}

export function buildSanitizedAuditDetail(input: {
  host: string;
  port: number;
  username: string;
  authType: SshAuthType;
  mode?: AgentMode;
  agentId?: string | null;
  agentName?: string;
  ok: boolean;
}): Record<string, string | number | boolean | null> {
  return {
    host: input.host,
    port: input.port,
    username: input.username,
    authType: input.authType,
    ...(input.mode ? { mode: input.mode } : {}),
    agentId: input.agentId ?? null,
    ...(input.agentName ? { agentName: input.agentName } : {}),
    ok: input.ok,
  };
}

export function sanitizeSecretFromText(
  text: string,
  secrets: Array<string | undefined | null>
): string {
  let out = text;
  for (const s of secrets) {
    if (!s || s.length < 2) continue;
    out = out.split(s).join("[REDACTED]");
  }
  out = out.replace(
    /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g,
    "[REDACTED_PRIVATE_KEY]"
  );
  return out;
}

export function normalizeRemotePlatform(
  unameS: string,
  unameM: string
): { os: AgentOs; arch: AgentArch } {
  const rawOs = unameS.trim().toLowerCase();
  const rawArch = unameM.trim().toLowerCase();

  let os: AgentOs;
  if (rawOs === "linux") {
    os = "linux";
  } else if (rawOs === "darwin") {
    os = "darwin";
  } else {
    throw new Error(`Unsupported remote OS: ${unameS.trim()}`);
  }

  let arch: AgentArch;
  if (rawArch === "x86_64" || rawArch === "amd64") {
    arch = "amd64";
  } else if (rawArch === "aarch64" || rawArch === "arm64") {
    arch = "arm64";
  } else {
    throw new Error(`Unsupported remote arch: ${unameM.trim()}`);
  }

  return { os, arch };
}

export interface SshDeployStep {
  step: string;
  ok: boolean;
  message: string;
}

export interface SshDeployResult {
  ok: boolean;
  steps: SshDeployStep[];
  error?: string;
}

export function connectSsh(config: ConnectConfig): Promise<Client> {
  return new Promise((resolve, reject) => {
    const conn = new Client();
    let settled = false;

    const timer = setTimeout(() => {
      if (!settled) {
        settled = true;
        conn.destroy();
        reject(new Error("SSH connection timed out after 30s"));
      }
    }, SSH_TIMEOUT_MS);

    if (config.password) {
      conn.on("keyboard-interactive", (_name, _instructions, _lang, prompts, finish) => {
        finish(prompts.map(() => String(config.password ?? "")));
      });
    }

    conn
      .once("ready", () => {
        if (!settled) {
          settled = true;
          clearTimeout(timer);
          resolve(conn);
        }
      })
      .once("error", (err) => {
        if (!settled) {
          settled = true;
          clearTimeout(timer);
          reject(err);
        }
      })
      .connect({
        ...config,
        ...(config.password ? { tryKeyboard: true } : {}),
        readyTimeout: SSH_TIMEOUT_MS,
      });
  });
}

function execRemote(
  conn: Client,
  command: string
): Promise<{ code: number; stdout: string; stderr: string }> {
  return new Promise((resolve, reject) => {
    let settled = false;
    const timer = setTimeout(() => {
      if (!settled) {
        settled = true;
        reject(new Error("Remote command timed out after 30s"));
      }
    }, SSH_TIMEOUT_MS);

    conn.exec(command, (err, stream) => {
      if (err) {
        if (!settled) {
          settled = true;
          clearTimeout(timer);
          reject(err);
        }
        return;
      }

      let stdout = "";
      let stderr = "";

      stream.on("data", (chunk: Buffer) => {
        stdout += chunk.toString("utf8");
      });
      stream.stderr.on("data", (chunk: Buffer) => {
        stderr += chunk.toString("utf8");
      });
      stream.once("error", (streamErr: Error) => {
        if (!settled) {
          settled = true;
          clearTimeout(timer);
          reject(streamErr);
        }
      });
      stream.once("close", (code: number | null) => {
        if (!settled) {
          settled = true;
          clearTimeout(timer);
          resolve({
            code: code ?? -1,
            stdout: stdout.trim(),
            stderr: stderr.trim(),
          });
        }
      });
    });
  });
}

function openSftp(conn: Client): Promise<SFTPWrapper> {
  return new Promise((resolve, reject) => {
    conn.sftp((err, sftp) => {
      if (err) reject(err);
      else resolve(sftp);
    });
  });
}

function sftpWriteBuffer(
  sftp: SFTPWrapper,
  remotePath: string,
  data: Buffer,
  mode: number
): Promise<void> {
  return new Promise((resolve, reject) => {
    let settled = false;
    const timer = setTimeout(() => {
      if (!settled) {
        settled = true;
        reject(new Error(`SFTP upload to ${remotePath} timed out after 30s`));
      }
    }, SSH_TIMEOUT_MS);

    const ws = sftp.createWriteStream(remotePath, { mode });
    ws.once("error", (err: Error) => {
      if (!settled) {
        settled = true;
        clearTimeout(timer);
        reject(err);
      }
    });
    ws.once("close", () => {
      if (!settled) {
        settled = true;
        clearTimeout(timer);
        resolve();
      }
    });
    ws.end(data);
  });
}

export function buildSshConnectConfig(parsed: {
  host: string;
  port: number;
  username: string;
  authType: SshAuthType;
  password?: string;
  privateKey?: string;
  passphrase?: string;
}): ConnectConfig {
  const cfg: ConnectConfig = {
    host: parsed.host,
    port: parsed.port,
    username: parsed.username,
    readyTimeout: SSH_TIMEOUT_MS,
  };
  if (parsed.authType === "password") {
    cfg.password = parsed.password;
  } else {
    cfg.privateKey = parsed.privateKey;
    if (parsed.passphrase) {
      cfg.passphrase = parsed.passphrase;
    }
  }
  return cfg;
}

export async function sshDeployAgent(
  input: SshDeployParams
): Promise<SshDeployResult> {
  const parsed = SshDeployParamsSchema.parse(input);
  const secrets = [parsed.password, parsed.privateKey, parsed.passphrase, parsed.token];
  const steps: SshDeployStep[] = [];
  let conn: Client | null = null;
  let uploadDir: string | undefined;
  const service = getSshAgentService(parsed.mode);
  const unitFile = `/etc/systemd/system/${service.name}.service`;

  const fail = (step: string, err: unknown): SshDeployResult => {
    const rawMsg = err instanceof Error ? err.message : String(err);
    const message = sanitizeSecretFromText(rawMsg, secrets);
    steps.push({ step, ok: false, message });
    return { ok: false, steps, error: message };
  };

  try {
    // Step 1: Connect and detect platform
    let platform: { os: AgentOs; arch: AgentArch };
    let privilegePrefix = "";
    try {
      conn = await connectSsh(buildSshConnectConfig(parsed));
      const probe = await execRemote(
        conn,
        'printf "%s|%s|%s" "$(uname -s)" "$(uname -m)" "$(id -u)"'
      );
      if (probe.code !== 0) {
        throw new Error(probe.stderr || `Platform probe failed (exit ${probe.code})`);
      }
      const [unameS = "", unameM = "", uidStr = ""] = probe.stdout.split("|");
      platform = normalizeRemotePlatform(unameS, unameM);
      if (platform.os === "darwin" && (parsed.mode === "sniff" || parsed.mode === "unified")) {
        throw new Error("统一 Agent 和旁路抓包仅支持 Linux。macOS 可部署反向代理或流量镜像。");
      }
      privilegePrefix = uidStr.trim() === "0" ? "" : "sudo -n ";
      if (parsed.mode==="unified") {
        const free=await execRemote(conn,`${privilegePrefix}test ! -e ${service.config} && ${privilegePrefix}test ! -L ${service.config}`);
        if (free.code!==0) throw new Error("目标机已有统一 Agent 或无权检查配置，请使用节点管理中的升级操作。");
      }
      steps.push({
        step: "SSH 连接与环境探测",
        ok: true,
        message: `已连接 ${parsed.username}@${parsed.host}:${parsed.port}，目标平台 ${platform.os}/${platform.arch}`,
      });
    } catch (err) {
      return fail("SSH 连接与环境探测", err);
    }

    // Step 2: Upload static binary via SFTP
    let sftp: SFTPWrapper;
    try {
      const binary = await readAgentBinary(platform.os, platform.arch, parsed.distDir);
      sftp = await openSftp(conn);
      const staging = await execRemote(conn, "umask 077 && mktemp -d /tmp/ocula-agent.XXXXXXXXXX");
      const dir = staging.stdout.trim();
      if (staging.code !== 0 || !/^\/tmp\/ocula-agent\.[a-z0-9]{10}$/i.test(dir)) {
        throw new Error("无法创建 SSH 部署临时目录");
      }
      uploadDir = dir;
      await sftpWriteBuffer(sftp, `${uploadDir}/agent`, binary.buffer, 0o755);
      steps.push({
        step: "SFTP 上传 Agent 二进制",
        ok: true,
        message: `已上传 ${binary.filename}（${(binary.size / 1024 / 1024).toFixed(2)} MB，SHA-256 ${binary.sha256.slice(0, 12)}...）`,
      });
    } catch (err) {
      return fail("SFTP 上传 Agent 二进制", err);
    }

    // Step 3: Install binary & write 0600 config
    try {
      const configJson = JSON.stringify(
        buildAgentConfigObject({
          serverUrl: parsed.serverUrl,
          token: parsed.token,
          mode: parsed.mode,
          iface: parsed.iface,
          ports: parsed.ports,
          listen: parsed.listen,
          target: parsed.target,
        }),
        null,
        2
      );
      await sftpWriteBuffer(
        sftp,
        `${uploadDir}/config.json`,
        Buffer.from(configJson + "\n", "utf8"),
        0o600
      );
      const installCmd = [
        `${privilegePrefix}install -m 0755 ${uploadDir}/agent ${service.binary}`,
        `${privilegePrefix}mkdir -p /etc/ocula`,
        `${privilegePrefix}chmod 0700 /etc/ocula`,
        `${privilegePrefix}install -m 0600 ${uploadDir}/config.json ${service.config}`,
      ].join(" && ");
      const res = await execRemote(conn, installCmd);
      if (res.code !== 0) {
        throw new Error(
          res.stderr ||
            `安装二进制或写入配置失败（exit ${res.code}，非 root 用户需配置免密 sudo）`
        );
      }
      steps.push({
        step: "安装二进制与 0600 配置",
        ok: true,
        message: `已安装至 ${service.binary} 并写入 0600 权限 ${service.config}`,
      });
    } catch (err) {
      return fail("安装二进制与 0600 配置", err);
    }

    // Step 4: Configure & start systemd service
    try {
      if (platform.os !== "linux") {
        steps.push({
          step: "注册 systemd 服务",
          ok: true,
          message: `macOS 文件已安装，请在目标机运行 sudo ${service.binary} --config ${service.config}`,
        });
      } else {
        const unitContent = renderSystemdUnit(parsed.mode, service);
        await sftpWriteBuffer(
          sftp,
          `${uploadDir}/agent.service`,
          Buffer.from(unitContent, "utf8"),
          0o644
        );
        const systemdCmd = [
          `${privilegePrefix}install -m 0644 ${uploadDir}/agent.service ${unitFile}`,
          `${privilegePrefix}systemctl daemon-reload`,
          `${privilegePrefix}systemctl enable --now ${service.name}`,
          `${privilegePrefix}systemctl restart ${service.name}`,
        ].join(" && ");
        const res = await execRemote(conn, systemdCmd);
        if (res.code !== 0) {
          throw new Error(res.stderr || `注册并启动 systemd 服务失败 (exit ${res.code})`);
        }
        steps.push({
          step: "注册并启动 systemd 服务",
          ok: true,
          message:
            parsed.mode === "sniff"
              ? "已注册 ocula-agent.service（含 CAP_NET_RAW/CAP_NET_ADMIN），无需修改任何 Nginx 配置"
              : `已注册并启动 ${service.name}.service`,
        });
      }
    } catch (err) {
      return fail("注册并启动 systemd 服务", err);
    }

    // Step 5: Verify service active
    try {
      if (platform.os !== "linux") {
        steps.push({
          step: "校验服务存活状态",
          ok: true,
          message: "文件部署完成（非 Linux 环境跳过 systemctl 检查）",
        });
      } else {
        const checkRes = await execRemote(
          conn,
          `${privilegePrefix}systemctl is-active ${service.name} || (sleep 1 && ${privilegePrefix}systemctl is-active ${service.name})`
        );
        const status = checkRes.stdout.split("\n").pop()?.trim() || "unknown";
        if (checkRes.code !== 0 || status !== "active") {
          throw new Error(`${service.name} 服务未处于 active 状态（当前: ${status}）`);
        }
        steps.push({
          step: "校验服务存活状态",
          ok: true,
          message: `systemctl is-active ${service.name} => active（采集探针已正常运行）`,
        });
      }
    } catch (err) {
      return fail("校验服务存活状态", err);
    }

    return { ok: true, steps };
  } finally {
    if (conn) {
      if (uploadDir) {
        await execRemote(conn, `rm -rf ${uploadDir}`).catch(() => undefined);
      }
      conn.end();
    }
  }
}

export async function sshUninstallAgent(
  input: SshUninstallParams
): Promise<SshDeployResult> {
  const parsed = SshUninstallParamsSchema.parse(input);
  const service = getSshAgentService(parsed.mode);
  const unitFile = `/etc/systemd/system/${service.name}.service`;
  const secrets = [parsed.password, parsed.privateKey, parsed.passphrase];
  const steps: SshDeployStep[] = [];
  let conn: Client | null = null;

  const fail = (step: string, err: unknown): SshDeployResult => {
    const rawMsg = err instanceof Error ? err.message : String(err);
    const message = sanitizeSecretFromText(rawMsg, secrets);
    steps.push({ step, ok: false, message });
    return { ok: false, steps, error: message };
  };

  try {
    let privilegePrefix = "";
    try {
      conn = await connectSsh(buildSshConnectConfig(parsed));
      const uidRes = await execRemote(conn, "id -u");
      privilegePrefix = uidRes.stdout.trim() === "0" ? "" : "sudo -n ";
      steps.push({
        step: "建立 SSH 连接",
        ok: true,
        message: `已连接 ${parsed.username}@${parsed.host}:${parsed.port}`,
      });
    } catch (err) {
      return fail("建立 SSH 连接", err);
    }

    try {
      const stopCmd = [
        `if command -v systemctl >/dev/null 2>&1 && test -f ${unitFile}; then ${privilegePrefix}systemctl disable --now ${service.name}; fi`,
        `${privilegePrefix}rm -f ${unitFile}`,
        `if command -v systemctl >/dev/null 2>&1; then ${privilegePrefix}systemctl daemon-reload >/dev/null 2>&1 || true; fi`,
      ].join(" && ");
      const res = await execRemote(conn, stopCmd);
      if (res.code !== 0) {
        throw new Error(res.stderr || `停用并移除 systemd 服务失败 (exit ${res.code})`);
      }
      steps.push({
        step: "停用并删除 systemd 服务",
        ok: true,
        message: `已停用并清理 ${service.name}.service`,
      });
    } catch (err) {
      return fail("停用并删除 systemd 服务", err);
    }

    try {
      const cleanCmd = [
        `${privilegePrefix}rm -f ${service.config} ${service.binary}`,
        `${privilegePrefix}rmdir /etc/ocula 2>/dev/null || true`,
      ].join(" && ");
      const res = await execRemote(conn, cleanCmd);
      if (res.code !== 0) {
        throw new Error(res.stderr || `清理配置文件与二进制失败 (exit ${res.code})`);
      }
      steps.push({
        step: "清理配置与二进制文件",
        ok: true,
        message: `已删除 ${service.config} 与 ${service.binary}`,
      });
    } catch (err) {
      return fail("清理配置与二进制文件", err);
    }

    return { ok: true, steps };
  } finally {
    if (conn) {
      conn.end();
    }
  }
}

const SAFE_ABS_PATH_RE = /^\/[a-zA-Z0-9._/-]{1,256}$/;
function parseSafeAbsPath(raw?: string | null): string | null {
  if (!raw) return null;
  const cleaned = raw.trim().replace(/^["']|["']$/g, "");
  if (!SAFE_ABS_PATH_RE.test(cleaned) || cleaned.includes("..")) return null;
  return cleaned;
}

function parseSystemdExecStart(output: string): { bin: string | null; config: string | null } {
  const pathMatch = /(?:^|[\s{;])path=([^\s;]+)/.exec(output);
  const argvMatch = /argv\[\]=([^;]+)/.exec(output);
  const rawCmd = argvMatch ? argvMatch[1].trim() : output.replace(/^ExecStart=/, "").trim();
  const firstToken = rawCmd.split(/\s+/)[0] ?? "";
  const bin = parseSafeAbsPath(pathMatch?.[1]) ?? parseSafeAbsPath(firstToken);
  const cfgMatch = /--config(?:=|\s+)([^\s;]+)/.exec(rawCmd);
  const config = parseSafeAbsPath(cfgMatch?.[1]);
  return { bin, config };
}

export const upgradeRequest=SshConnectionBaseSchema.extend({
  agentId:z.string().trim().min(1).max(128),
  release:z.string().regex(/^\d{1,8}\.\d{1,8}\.\d{1,8}$/),
}).superRefine(validateAuthCredentials);

export async function sshUpgradeAgent(input:z.input<typeof upgradeRequest>,node:{
  tokenHash:string; mode:string; version:string|null;
}, sshOptions?: { fingerprint?: string }):Promise<SshDeployResult> {
  const parsed=upgradeRequest.parse(input);
  const mode=AgentModeSchema.safeParse(node.mode);
  const steps:SshDeployStep[]=[];
  const fail=(message:string)=>({ok:false,error:message,steps:[...steps,{step:"升级中止",ok:false,message}]});
  if (!mode.success || mode.data==="replay" || !/^[a-f0-9]{64}$/.test(node.tokenHash)) return fail("不支持此节点");
  if (versionState(node.version,parsed.release)!=="可升级" || await releaseVersion()!==parsed.release)
    return fail("目标版本无效或安装包已更新，请刷新列表");
  const service=getSshAgentService(mode.data);
  let bin=service.binary;
  let configPath=service.config;
  let conn:Client|undefined;
  let dir:string|undefined;
  try {
    const connectCfg = buildSshConnectConfig(parsed);
    if (sshOptions?.fingerprint) {
      connectCfg.hostVerifier = (raw: Buffer) => {
        const fp = "SHA256:" + crypto.createHash("sha256").update(raw).digest("base64").replace(/=+$/, "");
        return fp === sshOptions.fingerprint;
      };
    }
    conn=await connectSsh(connectCfg);
    const probe=await execRemote(conn,'printf "%s|%s|%s" "$(uname -s)" "$(uname -m)" "$(id -u)"');
    if (probe.code!==0) return fail("无法确认目标机平台与权限");
    const [os,arch,uid]=probe.stdout.split("|");
    const platform=normalizeRemotePlatform(os,arch);
    const linux=platform.os==="linux";
    const run=uid==="0"?"":"sudo -n ";
    const digest=linux?"sha256sum":"shasum -a 256";
    const binary=await readAgentBinary(platform.os,platform.arch);
    const expected=(await readChecksumsMap(binary.distRoot)).get(binary.filename);
    if (expected!==binary.sha256) return fail("安装包缺少可信校验值或文件已变更");
    if (linux) {
      const unitExec = await execRemote(conn, `${run}systemctl show -p ExecStart ${service.name} 2>/dev/null || true`);
      if (unitExec.code === 0 && unitExec.stdout) {
        const detected = parseSystemdExecStart(unitExec.stdout);
        if (detected.bin) bin = detected.bin;
        if (detected.config) configPath = detected.config;
      }
    }
    // Only the digest is compared on the target. Never return configuration or credentials to the client.
    const check=await execRemote(conn,[
      `${run}test -f ${configPath}`,
      `${run}test -x ${bin}`,
      `test "$(${run}sed -n 's/.*"token"[[:space:]]*:[[:space:]]*"\\([^"]*\\)".*/\\1/p' ${configPath} | head -n 1 | tr -d '\\r\\n' | ${digest} | cut -d' ' -f1)" = '${node.tokenHash}'`,
      `test "$(${run}${bin} --version)" = 'ocula-agent ${node.version?.replace(/^v/,"")}'`,
      ...(linux?[`${run}systemctl is-active --quiet ${service.name}`]:[]),
    ].join(" && "));
    if (check.code!==0) {
      return fail(`节点核对未通过（程序 ${bin}，配置 ${configPath}，服务 ${service.name}），请确认节点身份、版本、服务运行状态及权限`);
    }
    steps.push({step:"核对节点与版本",ok:true,message:`${binary.filename} · ${node.version} → ${parsed.release}（${bin}）`});
    const staging=await execRemote(conn,"umask 077 && mktemp -d /tmp/ocula-agent.XXXXXXXXXX");
    if (staging.code!==0 || !/^\/tmp\/ocula-agent\.[a-zA-Z0-9_-]{10}$/.test(staging.stdout)) return fail("无法在目标机创建临时目录");
    dir=staging.stdout;
    await sftpWriteBuffer(await openSftp(conn),dir+"/agent",binary.buffer,0o600);
    const lock=bin+".ocula-backup";
    const restart=linux?`${run}systemctl restart ${service.name} && sleep 2 && ${run}systemctl is-active --quiet ${service.name}`:"true";
    // Keep the backup on the same filesystem, preserve owner/mode/file capabilities, and leave backup if rollback fails.
    const result=await execRemote(conn,`set -e
PATH="$PATH:/usr/sbin:/sbin"
${run}mkdir -m 700 ${lock}
trap '${run}rm -f ${lock}/next; ${run}rmdir ${lock} 2>/dev/null || true' EXIT
CAPS=""
GETCAP=$(command -v getcap 2>/dev/null || true)
SETCAP=$(command -v setcap 2>/dev/null || true)
if [ -n "$GETCAP" ]; then
  CAPS=$(${run}"$GETCAP" ${bin} 2>/dev/null | sed -E 's|^[^[:space:]]+[[:space:]]+(=[[:space:]]+)?||' | tr -d '\\r\\n' || true)
fi
${run}install -m 0755 ${dir}/agent ${lock}/next
${run}chown --reference=${bin} ${lock}/next 2>/dev/null || true
${run}chmod --reference=${bin} ${lock}/next 2>/dev/null || true
if [ -n "$CAPS" ] && [ -n "$SETCAP" ]; then
  ${run}"$SETCAP" "$CAPS" ${lock}/next
fi
test "$(${run}${digest} ${lock}/next | cut -d' ' -f1)" = '${expected}'
test "$(${run}${lock}/next --version)" = 'ocula-agent ${parsed.release}'
${run}cp -a ${bin} ${lock}/old 2>/dev/null || ${run}cp -p ${bin} ${lock}/old
if [ -n "$CAPS" ] && [ -n "$SETCAP" ]; then
  ${run}"$SETCAP" "$CAPS" ${lock}/old 2>/dev/null || true
fi
${run}mv -f ${lock}/next ${bin}
if ${restart}; then
  ${run}rm -f ${lock}/old
else
  ${run}mv -f ${lock}/old ${bin} || exit 43
  ${restart} || exit 43
  exit 42
fi`);
    if (result.code===42) return fail("新服务启动失败，已自动恢复旧版本");
    if (result.code===43) return fail("自动回滚未完成，请立即检查目标机服务与备份");
    if (result.code!==0) return fail(`安装校验或替换失败（exit ${result.code}）${result.stderr ? "：" + sanitizeSecretFromText(result.stderr.slice(0, 200), [parsed.password, parsed.privateKey, parsed.passphrase]) : ""}`);
    steps.push({step:"替换二进制",ok:true,message:linux?"校验通过（已保留原路径、权限与网络抓包能力），服务已重启，等待心跳确认版本":"文件已更新，请在 macOS 重启对应进程并等待心跳"});
    return {ok:true,steps};
  } catch (err) {
    if (err instanceof AgentBinaryError) return fail("此平台的安装包不可用");
    const detail = err instanceof Error ? sanitizeSecretFromText(err.message.slice(0, 180), [parsed.password, parsed.privateKey, parsed.passphrase]) : "";
    return fail(`SSH 连接或升级中断${detail ? "（" + detail + "）" : ""}，请核实远端版本和服务状态`);
  } finally {
    if (conn && dir) {
      try { await execRemote(conn,`rm -f ${dir}/agent && rmdir ${dir}`); }
      catch { console.warn("[ocula] agent upgrade temporary file cleanup failed"); }
    }
    conn?.end();
  }
}
