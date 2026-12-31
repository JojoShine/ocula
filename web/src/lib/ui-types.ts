import type { PaginationMeta } from "./pagination";
import { appPath } from "./app-path";
export type { PaginationMeta } from "./pagination";

export type NavTabId =
  | "health"
  | "incidents"
  | "inbox"
  | "members"
  | "alerts"
  | "graph"
  | "businesses"
  | "topology"
  | "assets"
  | "field-review"
  | "facts"
  | "external-alerts"
  | "behavior"
  | "east-west"
  | "baselines"
  | "observations"
  | "monitors"
  | "devices"
  | "network"
  | "attack-attempts"
  | "ip-guard"
  | "attack-events"
  | "scans"
  | "agents"
  | "collectors"
  | "engines";

export type FactSource = "external" | "passive_traffic" | "active_probe" | "both";

export type ScanProfileId =
  | "exposures"
  | "headers_cors"
  | "tls"
  | "api_reverify";

export type ScanJobStatus =
  | "queued"
  | "running"
  | "completed"
  | "failed"
  | "cancelled";

export type ThemeMode = "light" | "dark";

export type Severity = "critical" | "high" | "medium" | "low";

export type FactStatus =
  | "open"
  | "confirmed"
  | "mitigated"
  | "ignored"
  | "reopened"
  | "observing";

export type AssetStatus = "shadow" | "registered" | "ignored";

export type AssetEnvironment = "prod" | "staging" | "internal" | "unknown";

export type AssetExposure = "public" | "internal" | "unknown";

export type SensitivityLevel = "L4" | "L3" | "L2" | "L1";

export interface AuthMeResponse {
  role?: string;
  authenticated: boolean;
  username: string | null;
}

export interface LoginResponse {
  role?: string;
  ok: boolean;
  username: string;
}

export interface OverviewKpi {
  assetsTotal: number;
  shadowAssets: number;
  endpointsTotal: number;
  shadowEndpoints: number;
  openFactsTotal: number;
  criticalHighFacts: number;
  reopenedFacts: number;
  sensitiveFieldsTotal: number;
  onlineAgents: number;
}

export interface PriorityFactItem {
  id: string;
  assetId: string;
  endpointId: string;
  ruleId: string;
  title: string;
  severity: string;
  priorityScore: number;
  status: string;
  occurrenceCount: number;
  maxAffectedRecords: number;
  firstSeenAt: string;
  lastSeenAt: string;
  asset: {
    id: string;
    host: string;
    serviceName: string | null;
    environment: string;
    exposure: string;
    status: string;
  };
  endpoint: {
    id: string;
    method: string;
    normalizedPath: string;
    observedPort: number;
    authType: string;
    isShadow: boolean;
  };
  rule: {
    id: string;
    code: string;
    name: string;
    severity: string;
    owaspApiTag: string | null;
    inTheWild: boolean;
  };
}

export interface SensitiveDistributionItem {
  dataType: string;
  level: string;
  endpointCount: number;
  fieldCount: number;
  totalHits: number;
}

export interface TrendPoint {
  date: string;
  newFacts: number;
  evidences: number;
}

export interface SeverityBreakdown {
  critical: number;
  high: number;
  medium: number;
  low: number;
}

export interface StatusBreakdown {
  open: number;
  reopened: number;
  confirmed: number;
  fixed: number;
  false_positive: number;
  accepted: number;
  observing: number;
}

export interface GovernanceSummary {
  expiringWhitelists: number;
  expiredWhitelists: number;
  driftedWhitelists: number;
  zombieWhitelists: number;
  observeRulesCount: number;
  observingFactsCount: number;
  overriddenRulesCount: number;
}

export interface AuthBreakdownItem {
  authType: string;
  count: number;
}

export interface TopRiskyAssetItem {
  id: string;
  host: string;
  serviceName: string | null;
  status: string;
  exposure: string;
  endpointCount: number;
  shadowEndpointCount: number;
  openFactsCount: number;
  sensitiveFieldCount: number;
  maxPriority: number;
}

export interface RuleHitBreakdownItem {
  code: string;
  name: string;
  severity: string;
  owaspApiTag: string | null;
  inTheWild: boolean;
  factCount: number;
  totalOccurrences: number;
}

export interface OverviewResponse {
  kpi: OverviewKpi;
  assetsTotal: number;
  shadowAssets: number;
  endpointsTotal: number;
  shadowEndpoints: number;
  openFactsTotal: number;
  criticalHighFacts: number;
  reopenedFacts: number;
  sensitiveFieldsTotal: number;
  onlineAgents: number;
  priorityFacts: PriorityFactItem[];
  sensitiveDistribution: SensitiveDistributionItem[];
  recentTrend: TrendPoint[];
  severityBreakdown: SeverityBreakdown;
  statusBreakdown: StatusBreakdown;
  authBreakdown: AuthBreakdownItem[];
  topRiskyAssets: TopRiskyAssetItem[];
  ruleHitBreakdown: RuleHitBreakdownItem[];
  governanceSummary: GovernanceSummary;
}

export type GraphNodeType =
  | "asset"
  | "endpoint"
  | "sensitive_field"
  | "fact"
  | "rule";

export interface GraphNodeDTO {
  id: string;
  nodeType: GraphNodeType;
  label: string;
  subtitle: string;
  severity?: string;
  level?: string;
  isShadow?: boolean;
  meta: Record<string, unknown>;
}

export interface GraphEdgeDTO {
  id: string;
  source: string;
  target: string;
  relation: string;
  weight: number;
}

export interface GraphResponse {
  nodes: GraphNodeDTO[];
  edges: GraphEdgeDTO[];
}

export interface AssetSensitiveFieldDTO {
  id: string;
  direction: string;
  jsonPath: string;
  dataType: string;
  level: string;
  maxBatchCount: number;
  hitCount: number;
  lastSeenAt: string;
}

export interface AssetEndpointDTO {
  resourceKind: import("./endpoint-kind").ResourceKind;
  id: string;
  assetId: string;
  method: string;
  normalizedPath: string;
  observedPort: number | null;
  authType: string;
  isShadow: boolean;
  hitCount: number;
  avgResponseBytes: number;
  statusCodesJson: unknown;
  requestKeysJson: unknown;
  responseKeysJson: unknown;
  firstSeenAt: string;
  lastSeenAt: string;
  sensitiveFields: AssetSensitiveFieldDTO[];
  activeRiskFactsCount: number;
}

export interface AssetItemDTO {
  pendingFields?: number;
  id: string;
  host: string;
  hostType: "domain" | "ip";
  serviceName: string | null;
  environment: AssetEnvironment | string;
  exposure: AssetExposure | string;
  status: AssetStatus | string;
  owner: string | null;
  tags: string[];
  scanAuthorized: boolean;
  scanTargetUrl: string | null;
  lastScannedAt: string | null;
  firstSeenAt: string;
  lastSeenAt: string;
  endpointsCount: number;
  shadowEndpointsCount: number;
  activeRiskFactsCount: number;
  endpoints: AssetEndpointDTO[];
  otherResources: AssetEndpointDTO[];
  resourceCounts?: Record<string, number>;
}

export interface AssetsListResponse {
  assets: AssetItemDTO[];
  total: number;
  page?: number;
  pageSize?: number;
  totalPages?: number;
  pagination?: PaginationMeta;
}

export interface PatchAssetPayload {
  serviceName?: string | null;
  environment?: AssetEnvironment;
  exposure?: AssetExposure;
  status?: AssetStatus;
  owner?: string | null;
  tags?: string[];
  scanAuthorized?: boolean;
  scanTargetUrl?: string | null;
}

export interface FactLatestEvidenceDTO {
  id: string;
  occurredAt: string;
  sourceIp: string | null;
  actorHash: string | null;
  httpStatus: number;
  authType: string;
  matchedDataTypes: string[];
  matchedPaths: string[];
  matchedCount: number;
}

export interface RawHttpPacketDTO {
  requestLine?: string;
  requestHeaders?: Record<string, string>;
  queryString?: string;
  requestBody?: string;
  responseStatus?: number;
  responseHeaders?: Record<string, string>;
  responseBody?: string;
  requestSnippet?: string;
  responseSnippet?: string;
  truncated?: boolean;
}

export interface FactEvidenceDTO {
  visitId?: string|null;
  webSource?:import("./review").WebSource;
  external?: {alertId?:string;signal?:string;check?:string;location?:string;packetId?:string;source?:string};
  bulk?: {windowed:boolean; phones?:import("./bulk-evidence").PhoneStats};
  id: string;
  occurredAt: string;
  sourceIp: string | null;
  actorHash: string | null;
  httpStatus: number;
  authType: string;
  matchedDataTypes: string[];
  matchedPaths: string[];
  matchedCount: number;
  summary: unknown;
  businessAvailable?: boolean;
  packetAvailable?: boolean;
  unavailable?: keyof typeof import("./packet-state").missingLabels;
  hasEphemeralPlaintext?: boolean;
  ephemeralAvailable?: boolean;
  ephemeralExpiresAt?: string | null;
  rawStorageMode?: "database_encrypted" | "memory" | "none";
  rawPacket?: RawHttpPacketDTO | null;
  agent?: {
    name: string;
    mode: string;
  } | null;
}

export type RevealEvidenceRawPayload = RawHttpPacketDTO;

export type RevealEvidenceResponse =
  | {
      available: true;
      evidenceId?: string;
      factId?: string;
      raw?: RevealEvidenceRawPayload;
      ephemeralRaw?: RevealEvidenceRawPayload;
      requestSnippet: string;
      responseSnippet: string;
      expiresAt: string | null;
      storage?: "database_encrypted" | "memory";
    }
  | {
      available: false;
      reason: string;
    };

export interface ShredEvidenceResponse {
  shredded: boolean;
  removed: boolean;
}

export interface FactListItemDTO {
  id: string;
  assetId: string;
  endpointId: string;
  ruleId: string;
  title: string;
  severity: string;
  priorityScore: number;
  status: string;
  source: FactSource | string;
  occurrenceCount: number;
  maxAffectedRecords: number;
  firstSeenAt: string;
  lastSeenAt: string;
  asset: {
    id: string;
    host: string;
    serviceName: string | null;
    environment: string;
    exposure: string;
    status: string;
    owner: string | null;
  };
  endpoint: {
    id: string;
    method: string;
    normalizedPath: string;
    observedPort: number;
    authType: string;
    isShadow: boolean;
    hitCount: number;
  };
  rule: {
    id: string;
    code: string;
    name: string;
    category: string;
    severity: string;
    owaspApiTag: string | null;
    cveId: string | null;
    inTheWild: boolean;
  };
  latestEvidence: FactLatestEvidenceDTO | null;
}

export interface FactsListResponse {
  facts: FactListItemDTO[];
  total: number;
  page?: number;
  pageSize?: number;
  totalPages?: number;
  pagination?: PaginationMeta;
}

export interface AgentNodeDTO {
  id: string;
  name: string;
  tokenPrefix: string;
  mode: string;
  version: string | null;
  status: string;
  lastHeartbeatAt: string | null;
  statsJson: Record<string, unknown> | null;
  hostFresh?: boolean;
  logCollection?: { path: string } | null;
  logCollections?: import("./agent-log-sources").LogCollection[];
  logChanges?: number;
  pendingLogs?: number;
  serviceCount?: number;
  flowEnabled?:boolean;flowDNS?:boolean;flowProcess?:boolean;
  collectionPolicy?: import("./agent-policy").CollectionPolicy;
  sshDevice?: { id: string; name: string; host: string; port: number; username: string } | null;
  createdAt: string;
  online: boolean;
}

export interface AgentsListResponse {
  release?:string|null;
  agents: AgentNodeDTO[];
  total: number;
}

export interface ScanLogEntryDTO {
  ts: string;
  level: "info" | "warn" | "error" | string;
  assetHost?: string;
  profile?: string;
  message: string;
}

export interface ScanAuthorizedAssetDTO {
  id: string;
  host: string;
  serviceName: string | null;
  scanTargetUrl: string | null;
  lastScannedAt: string | null;
}

export interface ScanJobDTO {
  id: string;
  trigger: "manual" | "scheduled" | string;
  actor: string;
  assetIds: string[];
  profiles: string[];
  status: ScanJobStatus | string;
  totalTargets: number;
  requestsSent: number;
  findingsCount: number;
  newFactsCount: number;
  summaryJson: Record<string, unknown> | null;
  logsJson: ScanLogEntryDTO[] | null;
  errorMessage: string | null;
  startedAt: string | null;
  finishedAt: string | null;
  createdAt: string;
}

export interface ScanScheduleDTO {
  id: string;
  name: string;
  enabled: boolean;
  dayOfWeek: number;
  hour: number;
  minute: number;
  profiles: string[];
  includeAllAuthorized: boolean;
  lastRunAt: string | null;
  nextRunAt: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface ScansListResponse {
  jobs: ScanJobDTO[];
  total?: number;
  page?: number;
  pageSize?: number;
  totalPages?: number;
  pagination?: PaginationMeta;
  authorizedAssetsCount: number;
  authorizedAssets: ScanAuthorizedAssetDTO[];
}

export class ApiError extends Error {
  status: number;
  details?: unknown;

  constructor(message: string, status: number, details?: unknown) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.details = details;
  }
}

let readOnlyClient = false;
export function setReadOnlySession(enabled: boolean) {
  readOnlyClient = enabled;
}

export async function apiFetch<T>(
  url: string,
  init: RequestInit = {}
): Promise<T> {
  const method = (init.method ?? "GET").toUpperCase();
  if (
    readOnlyClient &&
    method !== "GET" &&
    method !== "HEAD" &&
    !url.startsWith("/api/v1/auth/logout") &&
    !url.startsWith("/api/v1/auth/password")
  ) {
    throw new ApiError("当前为只读账号，无此操作权限。", 403);
  }
  const headers = new Headers(init.headers);
  const hasBody = init.body !== undefined && init.body !== null;
  const isFormData =
    typeof FormData !== "undefined" && init.body instanceof FormData;

  if (hasBody && !isFormData && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }

  const res = await fetch(appPath(url), {
    credentials: "include",
    ...init,
    headers,
  });

  const text = await res.text();
  let parsed: unknown = null;
  if (text) {
    try {
      parsed = JSON.parse(text);
    } catch {
      parsed = text;
    }
  }

  if (!res.ok) {
    let message = `请求失败 (${res.status})`;
    let details: unknown;
    if (parsed && typeof parsed === "object") {
      const obj = parsed as Record<string, unknown>;
      if (typeof obj.error === "string" && obj.error.trim()) {
        message = obj.error;
      } else if (typeof obj.message === "string" && obj.message.trim()) {
        message = obj.message;
      }
      details = obj.details;
    }
    throw new ApiError(message, res.status, details);
  }

  return parsed as T;
}

export const SEVERITY_LABEL: Record<string, string> = {
  critical: "严重",
  high: "高危",
  medium: "中危",
  low: "低危",
};

export const SEVERITY_BADGE_CLASS: Record<string, string> = {
  critical:
    "bg-rose-100 text-rose-800 border-rose-300 dark:bg-rose-950/70 dark:text-rose-300 dark:border-rose-800",
  high:
    "bg-orange-100 text-orange-800 border-orange-300 dark:bg-orange-950/70 dark:text-orange-300 dark:border-orange-800",
  medium:
    "bg-amber-100 text-amber-800 border-amber-300 dark:bg-amber-950/70 dark:text-amber-300 dark:border-amber-800",
  low:
    "bg-sky-100 text-sky-800 border-sky-300 dark:bg-sky-950/70 dark:text-sky-300 dark:border-sky-800",
};

export const LEVEL_BADGE_CLASS: Record<string, string> = {
  L4: "bg-rose-100 text-rose-800 border-rose-300 dark:bg-rose-950/70 dark:text-rose-300 dark:border-rose-800",
  L3: "bg-orange-100 text-orange-800 border-orange-300 dark:bg-orange-950/70 dark:text-orange-300 dark:border-orange-800",
  L2: "bg-amber-100 text-amber-800 border-amber-300 dark:bg-amber-950/70 dark:text-amber-300 dark:border-amber-800",
  L1: "bg-slate-100 text-slate-700 border-slate-300 dark:bg-slate-800 dark:text-slate-300 dark:border-slate-700",
};

export const FACT_STATUS_LABEL: Record<string, string> = {
  open: "待确认",
  confirmed: "已确认",
  fixed: "已修复",
  false_positive: "误报",
  accepted: "风险接受",
  mitigated: "已缓解",
  ignored: "已忽略",
  reopened: "复发",
  observing: "观察中",
};

export const FACT_STATUS_BADGE_CLASS: Record<string, string> = {
  open: "bg-cyan-100 text-cyan-800 border-cyan-300 dark:bg-cyan-950/70 dark:text-cyan-300 dark:border-cyan-800",
  confirmed:
    "bg-rose-100 text-rose-800 border-rose-300 dark:bg-rose-950/70 dark:text-rose-300 dark:border-rose-800",
  reopened:
    "bg-fuchsia-100 text-fuchsia-800 border-fuchsia-300 dark:bg-fuchsia-950/70 dark:text-fuchsia-300 dark:border-fuchsia-800",
  fixed:
    "bg-emerald-100 text-emerald-800 border-emerald-300 dark:bg-emerald-950/70 dark:text-emerald-300 dark:border-emerald-800",
  mitigated:
    "bg-emerald-100 text-emerald-800 border-emerald-300 dark:bg-emerald-950/70 dark:text-emerald-300 dark:border-emerald-800",
  false_positive:
    "bg-slate-100 text-slate-700 border-slate-300 dark:bg-slate-800 dark:text-slate-300 dark:border-slate-700",
  accepted:
    "bg-amber-100 text-amber-800 border-amber-300 dark:bg-amber-950/70 dark:text-amber-300 dark:border-amber-800",
  ignored:
    "bg-slate-100 text-slate-700 border-slate-300 dark:bg-slate-800 dark:text-slate-300 dark:border-slate-700",
  observing:
    "bg-violet-100 text-violet-800 border-violet-300 dark:bg-violet-950/70 dark:text-violet-300 dark:border-violet-800",
};

export const ASSET_STATUS_LABEL: Record<string, string> = {
  shadow: "影子资产",
  registered: "已纳管",
  ignored: "已忽略",
};

export const ENVIRONMENT_LABEL: Record<string, string> = {
  prod: "生产",
  staging: "预发",
  internal: "内网",
  unknown: "未知",
};

export const EXPOSURE_LABEL: Record<string, string> = {
  public: "公网暴露",
  internal: "仅内网",
  unknown: "未知暴露面",
};

export const AUTH_TYPE_LABEL: Record<string, string> = {
  mixed:"鉴权识别不一致",
  none: "未识别常规凭据",
  bearer: "Bearer",
  bearer_jwt: "Bearer JWT",
  api_key: "API Key",
  management_signature: "管理签名",
  signed_link: "签名链接",
  cookie: "Cookie",
  basic: "Basic",
  oauth2: "OAuth2",
  unknown: "未知",
};

export const DATA_TYPE_LABEL: Record<string, string> = {
  cn_phone: "手机号",
  phone: "手机号",
  china_id_card: "身份证号",
  id_card: "身份证号",
  bank_card: "银行卡号",
  email: "电子邮箱",
  jwt: "JWT 令牌",
  password: "明文密码",
  aliyun_ak: "阿里云 AccessKey ID",
  aws_ak: "AWS Access Key ID",
  signed_resource: "签名资源",
  signed_resource_long: "签名有效期过长",
  signed_resource_scope: "签名范围待核实",
  private_key: "私钥",
  api_key: "API 密钥",
  access_token: "访问令牌",
  secret_key: "密钥 / Secret",
  credit_card: "信用卡号",
  address: "家庭地址",
  ip_address: "IP 地址",
  weak_password: "弱口令",
  cleartext_basic_auth: "Basic 明文认证",
  xss_payload: "XSS 攻击载荷",
  xss_reflected: "疑似脚本回显",
  sqli_payload: "SQL 注入",
  sql_error_leak: "SQL 报错泄露",
  path_traversal: "路径穿越 / LFI",
  cmd_injection_or_ssrf: "命令注入 / SSRF",
  sensitive_debug_path: "敏感调试路径暴露",
  stack_trace_leak: "异常堆栈泄露",
};

export function getDataTypeLabel(dataType: string): string {
  return DATA_TYPE_LABEL[dataType] ?? dataType;
}

export function formatTraffic(value: number | null, rate = false) {
  if (value === null) return "—";
  const units = rate ? ["bps", "Kbps", "Mbps", "Gbps", "Tbps"] : ["B", "KB", "MB", "GB", "TB"];
  let i = 0;
  while (value >= 1000 && i < units.length - 1) {
    value /= 1000;
    i++;
  }
  return value.toLocaleString("zh-CN", { maximumFractionDigits: i ? 2 : 0 }) + " " + units[i];
}

export function formatRelativeTime(iso: string | null | undefined): string {
  if (!iso) return "—";
  const ts = Date.parse(iso);
  if (!Number.isFinite(ts)) return "—";
  const diffSec = Math.max(0, Math.floor((Date.now() - ts) / 1000));
  if (diffSec < 60) return `${diffSec} 秒前`;
  const diffMin = Math.floor(diffSec / 60);
  if (diffMin < 60) return `${diffMin} 分钟前`;
  const diffHr = Math.floor(diffMin / 60);
  if (diffHr < 24) return `${diffHr} 小时前`;
  const diffDay = Math.floor(diffHr / 24);
  if (diffDay < 30) return `${diffDay} 天前`;
  return new Date(ts).toISOString().slice(0, 10);
}

export function formatDateTime(iso: string | null | undefined): string {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "—";
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(
    d.getHours()
  )}:${pad(d.getMinutes())}`;
}

export const VERIFICATION_METHOD = {
  evidence: "证据复核", artifact: "构建产物核验", owner: "业务方核实", manual: "人工核验",
} as const;
