import { z } from "zod";
import type { HostSystem } from "./host-metrics";
import { BUNDLED_CATALOG, matchComponentCves, versionMatchesRange, type AdvisoryCatalog } from "./cve-catalog";
import vendor from "./host-vendor-advisories.json";

export type AdvisorySeverity = "critical" | "high" | "medium" | "low";
export type AdvisoryCategory = "os" | "kernel" | "firmware" | "base" | "middleware" | "container";

export const softwareComponentSchema = z.object({
  name: z.string().max(64),
  version: z.string().max(128),
  source: z.enum(["host", "package", "container"]),
  detail: z.string().max(200).optional(),
  running: z.boolean().optional(),
  builtAt: z.string().max(32).optional(),
  versionSource: z.enum(["binary", "image"]).optional(),
  patchedCves: z.array(z.string().regex(/^CVE-\d{4}-\d{4,10}$/)).max(128).optional(),
});

export const osSecurityUpdateSchema = z.object({
  advisoryId: z.string().max(64),
  severity: z.enum(["critical", "high", "medium", "low"]),
  pkg: z.string().max(128),
  targetVersion: z.string().max(128).optional(),
  cveId: z.string().max(40).optional(),
});

export const hostSoftwareAuditSchema = z.object({
  windowsKB:z.array(z.string().regex(/^KB\d{5,9}$/)).max(128).optional().catch(undefined),
  defenderRealtime:z.boolean().optional().catch(undefined),
  architecture:z.string().regex(/^[\w.-]{1,32}$/).optional().catch(undefined),
  auditedAt: z.string(),
  virtualization: z.string().max(64).default("unknown"),
  biosVendor: z.string().max(128).optional(),
  biosVersion: z.string().max(128).optional(),
  biosDate: z.string().max(64).optional(),
  productName: z.string().max(128).optional(),
  microcode: z.string().max(64).optional(),
  kernelBuiltAt: z.string().max(32).optional(),
  osUpdateSource: z.string().max(64).optional(),
  osUpdates: z.array(osSecurityUpdateSchema).max(80).default([]),
  cpuVulnerabilities: z.array(z.string().max(200)).max(20).default([]),
  components: z.array(softwareComponentSchema).max(120).default([]),
});

export type SoftwareComponent = z.infer<typeof softwareComponentSchema>;
export type OsSecurityUpdate = z.infer<typeof osSecurityUpdateSchema>;
export type HostSoftwareAudit = z.infer<typeof hostSoftwareAuditSchema>;

export interface HostAdvisory {
  id: string;
  componentId?: string;
  category: AdvisoryCategory;
  severity: AdvisorySeverity;
  component: string;
  currentVersion: string;
  recommendedVersion: string;
  upstreamFix?: string;
  title: string;
  reason: string;
  source: "snapshot" | "host" | "package" | "container" | "firmware";
  cveIds?: string[];
  cvss?: number;
  kev?: boolean;
  running?: boolean;
}

export interface HostAdvisoryGroup {
  id: string;
  category: AdvisoryCategory;
  component: string;
  currentVersion: string;
  severity: AdvisorySeverity;
  kev: boolean;
  cves: number;
  suggestions: number;
}

type VendorExclusion = { component: string; version: string; cveId: string; basis: string };

export interface HostAdvisorySummary {
  vendorExclusions?: VendorExclusion[];
  pendingBackports?: { component: string; version: string; cveIds: string[] }[];
  total: number;
  groupCount: number;
  highest: AdvisorySeverity | null;
  counts: Record<AdvisorySeverity, number>;
  topTitle: string | null;
  auditedAt: string | null;
  virtualization: string | null;
  groups: HostAdvisoryGroup[];
}

const severityRank: Record<AdvisorySeverity, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
};

export function parseSoftwareAudit(raw: unknown): HostSoftwareAudit | null {
  if (!raw || typeof raw !== "object") return null;
  const parsed = hostSoftwareAuditSchema.safeParse(raw);
  return parsed.success ? parsed.data : null;
}

function parseSemver(raw: string): [number, number, number] | null {
  const m = raw.replace(/^\d+:/, "").match(/(\d+)(?:\.(\d+))?(?:\.(\d+))?/);
  if (!m) return null;
  return [Number(m[1]), Number(m[2] ?? 0), Number(m[3] ?? 0)];
}

function versionLt(v: [number, number, number], target: [number, number, number]): boolean {
  if (v[0] !== target[0]) return v[0] < target[0];
  if (v[1] !== target[1]) return v[1] < target[1];
  return v[2] < target[2];
}

function parseYear(dateStr?: string): number | null {
  if (!dateStr) return null;
  const m = dateStr.match(/\b(20\d{2}|19\d{2})\b/);
  return m ? Number(m[1]) : null;
}

function isVirtualHost(virt?: string, product?: string, vendor?: string): boolean {
  const v = (virt ?? "").toLowerCase();
  if (v && v !== "none" && v !== "unknown") return true;
  const text = `${product ?? ""} ${vendor ?? ""}`.toLowerCase();
  return /(kvm|qemu|vmware|virtualbox|hyper-v|xen|bochs|openstack|aliyun|ecs|cloud)/.test(text);
}

function componentKey(comp: SoftwareComponent) {
  return `${comp.source}:${comp.name.toLowerCase()}:${comp.version}:${comp.detail ?? ""}`;
}

function ubuntuPackage(comp: SoftwareComponent) {
  return comp.source === "package" && /-\d+ubuntu/i.test(comp.version);
}

function incompleteDatabase(comp: SoftwareComponent) {
  if (comp.source !== "container" || !/^\d+(?:\.\d+)*$/.test(comp.version)) return false;
  const parts = comp.version.split(".");
  if (comp.name.toLowerCase() === "redis") return parts.length < 3;
  return /^(postgres|postgresql)$/i.test(comp.name) && parts.length < (Number(parts[0]) >= 10 ? 2 : 3);
}

function evaluateMiddleware(comp: SoftwareComponent, nowYear: number): HostAdvisory | null {
  const name = comp.name.toLowerCase();
  const ver = comp.version;
  const sem = parseSemver(ver);
  const srcLabel = comp.source === "container" ? `容器 ${comp.detail ?? ""}`.trim() : comp.source === "package" ? "系统包" : "宿主机";
  const current = `${ver}（${srcLabel}）`;
  const source = comp.source;
  const idPrefix = componentKey(comp);

  if (name === "nginx" && sem && !ubuntuPackage(comp)) {
    if (versionLt(sem, [1, 24, 0])) {
      return {
        id: idPrefix, category: comp.source === "container" ? "container" : "middleware",
        severity: comp.running === false ? "medium" : "high",
        component: "Nginx", currentVersion: current, recommendedVersion: "1.26.3+ 或 1.28.x",
        title: `Nginx ${ver} 已停止维护`,
        reason: "低于 1.24 的 Nginx 主线已停止官方维护，存在 HTTP/2 Rapid Reset (CVE-2023-44487) 及多个历史安全修复缺失风险。",
        source, running: comp.running,
      };
    }
    if (versionLt(sem, [1, 26, 0])) {
      return {
        id: idPrefix, category: comp.source === "container" ? "container" : "middleware",
        severity: "medium",
        component: "Nginx", currentVersion: current, recommendedVersion: "1.26.3+ 或 1.28.x",
        title: `Nginx ${ver} 版本偏旧`,
        reason: "Nginx 1.24 分支已进入旧版维护期，建议升级至当前稳定分支以获取最新 TLS 与 HTTP 安全修复。",
        source, running: comp.running,
      };
    }
  }

  if ((name === "node" || name === "nodejs") && sem) {
    if (sem[0] < 18) {
      return {
        id: idPrefix, category: comp.source === "container" ? "container" : "middleware",
        severity: "critical",
        component: "Node.js", currentVersion: current, recommendedVersion: "22 LTS（或 20.18+）",
        title: `Node.js ${ver} 已停止维护`,
        reason: "Node.js 16 及更早版本已终止安全支持（EOL），内置 OpenSSL 与 HTTP 解析器存在多项已知高危漏洞。",
        source, running: comp.running,
      };
    }
    if (sem[0] === 18) {
      return {
        id: idPrefix, category: comp.source === "container" ? "container" : "middleware",
        severity: "high",
        component: "Node.js", currentVersion: current, recommendedVersion: "22 LTS（或 20.18+）",
        title: `Node.js 18 (${ver}) 已达 EOL`,
        reason: "Node.js 18 LTS 已于 2025 年 4 月停止官方安全维护，建议规划升级至 Node.js 22 LTS。",
        source, running: comp.running,
      };
    }
    if (sem[0] === 19 || sem[0] === 21 || sem[0] === 23) {
      return {
        id: idPrefix, category: comp.source === "container" ? "container" : "middleware",
        severity: "medium",
        component: "Node.js", currentVersion: current, recommendedVersion: "22 LTS",
        title: `Node.js ${ver} 为非 LTS 版本`,
        reason: "奇数主版本维护周期短且不提供长期安全支持，生产环境建议切换至 LTS 版本。",
        source, running: comp.running,
      };
    }
    if (sem[0] === 20 && versionLt(sem, [20, 18, 0])) {
      return {
        id: idPrefix, category: comp.source === "container" ? "container" : "middleware",
        severity: "medium",
        component: "Node.js", currentVersion: current, recommendedVersion: "20.18+ 或 22 LTS",
        title: `Node.js ${ver} 小版本落后`,
        reason: "缺少 20.x 近期安全维护更新（含 OpenSSL 与 HTTP/2 修复），建议更新至最新小版本。",
        source, running: comp.running,
      };
    }
  }

  // Older PostgreSQL branches still receive their independent EOL warning.
  if (incompleteDatabase(comp) && (name === "redis" || (sem && sem[0] >= 14))) {
    const component = name === "redis" ? "Redis" : "PostgreSQL";
    return {
      id: idPrefix, category: "container", severity: "low", component,
      currentVersion: current, recommendedVersion: `核实容器内的 ${component} 完整版本`,
      title: `${component} 小版本待核实`,
      reason: "仅获得镜像标签，无法确定补丁级别。请核对容器内的完整版本后再判断受影响范围。",
      source, running: comp.running,
    };
  }

  if (name === "redis" && sem) {
    if (versionLt(sem, [6, 2, 0])) {
      return {
        id: idPrefix, category: comp.source === "container" ? "container" : "middleware",
        severity: "high",
        component: "Redis", currentVersion: current, recommendedVersion: "7.2+ / 7.4+",
        title: `Redis ${ver} 已停止维护`,
        reason: "Redis 6.0 及更早版本已停止官方安全维护，建议升级至 7.2+ 并确认仅内网监听且启用认证。",
        source, running: comp.running,
      };
    }
    if (sem[0] === 7 && sem[1] === 0) {
      return {
        id: idPrefix, category: comp.source === "container" ? "container" : "middleware",
        severity: "medium",
        component: "Redis", currentVersion: current, recommendedVersion: "7.2+ / 7.4+",
        title: `Redis 7.0 (${ver}) 已停止维护`,
        reason: "Redis 7.0 分支已结束支持周期，建议升级至 7.2 或 7.4 稳定版。",
        source, running: comp.running,
      };
    }
  }

  if ((name === "postgres" || name === "postgresql") && sem) {
    if (sem[0] <= 12) {
      return {
        id: idPrefix, category: comp.source === "container" ? "container" : "middleware",
        severity: "high",
        component: "PostgreSQL", currentVersion: current, recommendedVersion: "16.x 或 17.x",
        title: `PostgreSQL ${ver} 已停止维护`,
        reason: `PostgreSQL ${sem[0]} 已终止社区安全更新（EOL），建议制定升级计划迁移至 16/17 版本。`,
        source, running: comp.running,
      };
    }
    if (sem[0] === 13) {
      return {
        id: idPrefix, category: comp.source === "container" ? "container" : "middleware",
        severity: "medium",
        component: "PostgreSQL", currentVersion: current, recommendedVersion: "16.x 或 17.x",
        title: `PostgreSQL 13 (${ver}) 已结束支持`,
        reason: "PostgreSQL 13 已于 2025 年 11 月到达生命周期终点，建议安排大版本升级。",
        source, running: comp.running,
      };
    }

  }

  if (name === "mysql" && sem) {
    if (versionLt(sem, [8, 0, 0])) {
      return {
        id: idPrefix, category: comp.source === "container" ? "container" : "middleware",
        severity: "high",
        component: "MySQL", currentVersion: current, recommendedVersion: "8.0.40+ 或 8.4 LTS",
        title: `MySQL ${ver} 已停止维护`,
        reason: "MySQL 5.7 及更早版本已于 2023 年 10 月 EOL，不再提供安全补丁。",
        source, running: comp.running,
      };
    }
  }

  if (name === "minio") {
    const m = ver.match(/RELEASE\.(\d{4})-(\d{2})-(\d{2})/i) ?? ver.match(/(20\d{2})[-.](\d{2})[-.](\d{2})/);
    if (m) {
      const year = Number(m[1]);
      if (nowYear - year >= 2) {
        return {
          id: idPrefix, category: comp.source === "container" ? "container" : "middleware",
          severity: nowYear - year >= 3 ? "high" : "medium",
          component: "MinIO", currentVersion: current, recommendedVersion: "最新稳定 RELEASE 版本",
          title: `MinIO (${m[1]}-${m[2]}) 版本过旧`,
          reason: "MinIO 版本滞后超过两年，存在历史信息泄露与权限校验修复缺失风险，建议升级镜像/二进制。",
          source, running: comp.running,
        };
      }
    }
  }

  if (name === "docker" && sem) {
    if (sem[0] < 24) {
      return {
        id: idPrefix, category: "base",
        severity: sem[0] < 20 ? "high" : "medium",
        component: "Docker Engine", currentVersion: current, recommendedVersion: "26.x / 27.x+",
        title: `Docker ${ver} 版本过旧`,
        reason: "Docker 23 及更早版本已停止维护，且旧版 containerd/runc 存在容器逃逸风险（如 CVE-2024-21626）。",
        source, running: comp.running,
      };
    }
  }

  if (name === "java" || name === "openjdk") {
    const major = ver.startsWith("1.8") ? 8 : sem?.[0] ?? null;
    if (major && major < 8) {
      return {
        id: idPrefix, category: comp.source === "container" ? "container" : "middleware",
        severity: "high",
        component: "Java / JDK", currentVersion: current, recommendedVersion: "JDK 17 LTS 或 21 LTS",
        title: `JDK ${ver} 已停止维护`,
        reason: "低于 JDK 8 的运行时已停止维护，存在大量已知反序列化与加密库安全风险。",
        source, running: comp.running,
      };
    }
    if (major && ![8, 11, 17, 21, 25].includes(major)) {
      return {
        id: idPrefix, category: comp.source === "container" ? "container" : "middleware",
        severity: "medium",
        component: "Java / JDK", currentVersion: current, recommendedVersion: "JDK 17 LTS 或 21 LTS",
        title: `JDK ${major} 为非 LTS 版本`,
        reason: "非长期支持 JDK 版本已不再接收季度安全补丁，建议切换至 LTS 版本。",
        source, running: comp.running,
      };
    }
  }

  if (name === "openssh" && sem) {
    // Check distro backport markers before flagging 8.5~9.7 for CVE-2024-6387
    const isDistroPatched = /ky10|ubuntu|deb\d+u/i.test(ver);
    if (versionLt(sem, [8, 0, 0])) {
      return {
        id: idPrefix, category: "base",
        severity: "high",
        component: "OpenSSH", currentVersion: current, recommendedVersion: "9.8p1+ 或发行版最新安全补丁包",
        title: `OpenSSH ${ver} 版本过旧`,
        reason: "OpenSSH 7.x 及更早版本缺乏多项现代加密与安全加固修复，请核对发行版安全更新。",
        source, running: true,
      };
    }
    if (!isDistroPatched && !versionLt(sem, [8, 5, 0]) && versionLt(sem, [9, 8, 0])) {
      return {
        id: idPrefix, category: "base",
        severity: "medium",
        component: "OpenSSH", currentVersion: current, recommendedVersion: "9.8p1+ 或确认发行版已合入 CVE-2024-6387 补丁",
        title: `OpenSSH ${ver} 需核对 CVE-2024-6387 补丁`,
        reason: "上游 OpenSSH 8.5p1–9.7p1 受 regreSSHion (CVE-2024-6387) 影响；若使用发行版仓库请核对安全更新号。",
        source, running: true,
      };
    }
  }

  if (name === "openssl" && sem) {
    if (versionLt(sem, [1, 1, 1])) {
      return {
        id: idPrefix, category: "base",
        severity: "high",
        component: "OpenSSL", currentVersion: current, recommendedVersion: "OpenSSL 3.0 LTS+ 或发行版受支持版本",
        title: `OpenSSL ${ver} 已停止维护`,
        reason: "OpenSSL 1.0.2 及更早版本已停止官方支持且不支持 TLS 1.3，存在多个已知高危密码学漏洞。",
        source, running: true,
      };
    }
  }

  return null;
}

const rpmFixes: Record<string, { rpm: string[]; errata: Record<string, string> }> = vendor.rpm;
const upstreamRanges: Record<string, Record<string, string[][]>> = { tomcat: vendor.tomcat, curl: vendor.curl };

function vendorExclusion(host: HostSystem, name: string, version: string, id: string, feeds: AdvisoryCatalog["vendor"]): string | undefined {
  const centos = host.osId === "centos" && /^7(?:\.|$)/.test(host.osVersion ?? "") && /\.el7(?:[._]|$)/.test(version);
  const kylin = /^(kylin|kylinos)$/.test(host.osId ?? "") && /^V?10(?:\.|$)/i.test(host.osVersion ?? "") && version.endsWith(".ky10");
  if ((centos || kylin) && host.kernel?.endsWith(".x86_64")) {
    const key = name + "@" + version;
    const record = rpmFixes[key];
    if (kylin && feeds?.kylin?.fixes[key]?.includes(id)) return "银河麒麟 V10 SP3 更新仓库修复记录";
    if (record?.errata[id]) return record.errata[id];
    if (record?.rpm.includes(id)) return (centos ? "CentOS 7" : "银河麒麟 V10") + " 软件包修复记录";
  }
  if (name !== "curl" && name !== "tomcat") return;
  const release = version.match(/^(\d+\.\d+\.\d+)(?:-\d+(?:\.p\d+)?\.(?:ky10|el7(?:_\d+)?(?:\.\d+)?(?:\.centos)?))?$/)?.[1];
  if (!release || (release !== version && !centos && !kylin)) return;
  if (name === "tomcat" && !release.startsWith("9.0.")) return;
  const ranges = (feeds?.[name]?.ranges ?? upstreamRanges[name])[id];
  if (ranges?.length && !ranges.some(([min, maxExclusive]) => versionMatchesRange(name, release, { min, maxExclusive }))) {
    const affected = ranges.map(([min, fixed]) => `≥ ${min} 且 < ${fixed}`).join(" 或 ");
    return (name === "tomcat" ? "Apache Tomcat 9" : "curl") + " 官方影响范围外（受影响版本 " + affected + "）";
  }
}

function evaluateMiddlewareCves(comp: SoftwareComponent, catalog: AdvisoryCatalog, host: HostSystem, exclusions: VendorExclusion[], pending: NonNullable<HostAdvisorySummary["pendingBackports"]>, match: typeof matchComponentCves): HostAdvisory[] {
  const name = comp.name.toLowerCase();
  const ver = comp.version;
  if (incompleteDatabase(comp)) return [];
  const ubuntu = ubuntuPackage(comp);
  const unverified: string[] = [];
  const matched = match(name, ver, catalog).filter(({ cveId, published, distroBackportAware }) => {
    if (comp.source !== "package") return true;
    if (comp.patchedCves?.includes(cveId)) return false;
    const basis = vendorExclusion(host, name, ver, cveId, catalog.vendor);
    if (basis) {
      exclusions.push({ component: name, version: ver, cveId, basis });
      return false;
    }
    // A later build date alone cannot establish whether a fix was backported.
    if (distroBackportAware && /ky10|deb\d+u|\.el\d+_\d+/i.test(ver) &&
        !(comp.builtAt && published && comp.builtAt.slice(0, 10) < published.slice(0, 10))) {
      unverified.push(cveId);
      return false;
    }
    return true;
  });
  if (unverified.length) pending.push({ component: name, version: ver, cveIds: unverified });
  if (!matched.length) return [];
  const srcLabel = comp.source === "container" ? `容器 ${comp.detail ?? ""}`.trim() : comp.source === "package" ? (comp.builtAt ? `系统包·构建于 ${comp.builtAt}` : "系统包") : comp.running ? "宿主机·运行中" : "宿主机";
  const current = `${ver}（${srcLabel}）`;
  const displayNames: Record<string, string> = {
    nginx: "Nginx", node: "Node.js", nodejs: "Node.js", redis: "Redis", postgres: "PostgreSQL",
    postgresql: "PostgreSQL", mysql: "MySQL", minio: "MinIO", docker: "Docker Engine",
    java: "Java / JDK", openjdk: "Java / JDK", openssh: "OpenSSH", openssl: "OpenSSL",
    sudo: "sudo", curl: "curl", glibc: "glibc", polkit: "polkit", systemd: "systemd",
    tomcat: "Apache Tomcat", nacos: "Nacos", haproxy: "HAProxy",
  };
  const compLabel = displayNames[name] ?? comp.name;
  const baseComps = new Set(["openssh", "openssl", "docker", "sudo", "curl", "glibc", "polkit", "systemd"]);
  const cat: AdvisoryCategory = comp.source === "container" ? "container" : baseComps.has(name) ? "base" : "middleware";
  const isDistroPkg = /ky10|ubuntu|deb\d+u|\.el\d+\b|\.el\d+_/i.test(ver);

  const recommendedVersion = comp.source === "container"
    ? "核对镜像内组件的受影响范围，用包含修复的受支持镜像重建并验证服务。"
    : comp.source === "package" && host.osId === "centos" && /^7(?:\.|$)/.test(host.osVersion ?? "")
    ? "CentOS Linux 7 已停止维护。先按完整包版本核对厂商补丁和回补记录，安排迁移到受支持的系统版本，迁移后复核。"
    : comp.source === "package" || isDistroPkg || ubuntu
    ? "按发行版安全公告核对完整包版本和回补记录，仍受影响时安装覆盖相关漏洞的厂商安全更新。"
    : "核对上游公告，选择覆盖本组适用漏洞的受支持版本，验证兼容性后升级。";
  const componentId = componentKey(comp);
  return matched.map(rule => {
    const buildNote = ubuntu
      ? "（仅上游版本范围匹配，本机安全更新记录未确认回补，请对照 Ubuntu 安全公告核实。）"
      : isDistroPkg && comp.builtAt && rule.published && comp.builtAt < rule.published
      ? `（该发行版包构建于 ${comp.builtAt}，早于漏洞披露日 ${rule.published}，需核实回补状态）`
      : isDistroPkg ? "（上游版本范围匹配，需核实发行版回补状态。）" : "";
    return {
      id: `cve:${componentId}:${rule.cveId}`,
      componentId,
      category: cat,
      severity: rule.severity,
      component: compLabel,
      currentVersion: current,
      recommendedVersion,
      upstreamFix: /\d+\.\d+/.test(rule.fixedVersion) ? rule.fixedVersion : undefined,
      title: rule.title.includes(rule.cveId) ? rule.title : `${rule.cveId} · ${rule.title}`,
      reason: `${rule.summary}${buildNote}`,
      source: comp.source,
      cveIds: [rule.cveId],
      cvss: rule.cvss,
      kev: rule.kev,
      running: comp.running,
    };
  });
}

export function evaluateHostAdvisories(
  host: HostSystem,
  audit: HostSoftwareAudit | null,
  now = new Date(),
  catalog: AdvisoryCatalog = BUNDLED_CATALOG,
  groupId?: string,
  match = matchComponentCves,
): HostAdvisorySummary & { advisories: HostAdvisory[] } {
  const advisories: HostAdvisory[] = [];
  const vendorExclusions: VendorExclusion[] = [];
  const pendingBackports: NonNullable<HostAdvisorySummary["pendingBackports"]> = [];
  const osId = (host.osId ?? "").toLowerCase();
  const osName = host.osName ?? "";
  const osVersion = host.osVersion ?? "";
  const kernel = host.kernel ?? "";
  const nowYear = now.getUTCFullYear();

  // Layer A: OS lifecycle & kernel checks (always available from existing host snapshot)
  if (osId === "centos" || /centos/i.test(osName)) {
    const major = Number((osVersion || osName).match(/\b(\d+)/)?.[1] ?? 0);
    if (major > 0 && major <= 8) {
      advisories.push({
        id: `os:centos:${major}`,
        category: "os",
        severity: "high",
        component: `CentOS Linux ${major}`,
        currentVersion: osName || `CentOS ${major}`,
        recommendedVersion: "银河麒麟 V10 SP3 (Halberd) / Rocky Linux 9 / Ubuntu 24.04 LTS",
        title: `CentOS ${major} 已停止维护`,
        reason: major === 7
          ? "CentOS 7 已于 2024-06-30 停止官方安全维护（EOL），官方仓库不再下发内核与基础组件安全补丁。"
          : `CentOS ${major} 已停止官方安全维护（EOL），建议制定系统迁移计划。`,
        source: "snapshot",
      });
    }
    if (/^3\.10\.0-(\d+)/.test(kernel)) {
      const rev = Number(kernel.match(/^3\.10\.0-(\d+)/)?.[1] ?? 0);
      if (rev > 0 && rev < 1160) {
        advisories.push({
          id: `kernel:el7:${rev}`,
          category: "kernel",
          severity: "high",
          component: "Linux 内核",
          currentVersion: kernel,
          recommendedVersion: "升级至受支持操作系统内核（4.19+ / 5.15+）",
          title: `内核 ${kernel} 严重过旧`,
          reason: `当前运行的是早期 CentOS 7 内核（3.10.0-${rev}），缺失多年提权与网络协议栈安全修复。`,
          source: "snapshot",
        });
      }
    }
  } else if (osId === "kylin" || osId === "kylinos" || /kylin|麒麟/i.test(osName)) {
    if (/lance|v2207/i.test(osName + " " + kernel) || /^4\.19\.90-52\./.test(kernel)) {
      advisories.push({
        id: "os:kylin:v2207",
        category: "kernel",
        severity: "medium",
        component: "银河麒麟 V10",
        currentVersion: `${osName || "Kylin V10"} · ${kernel}`,
        recommendedVersion: "银河麒麟 V10 SP3 (Halberd / v2401+)",
        title: "麒麟 V10 版本落后（Lance / v2207）",
        reason: "当前为 2022 年 Lance (v2207) 内核基线，落后于集群主流 Halberd (v2401) 维护版本，建议择机升级系统补丁包。",
        source: "snapshot",
      });
    }
  } else if (osId === "ubuntu" || /ubuntu/i.test(osName)) {
    const m = (osVersion || osName).match(/\b(16|18|20)\.04\b/);
    if (m) {
      const yr = Number(m[1]);
      advisories.push({
        id: `os:ubuntu:${m[0]}`,
        category: "os",
        severity: yr <= 18 ? "high" : "medium",
        component: `Ubuntu ${m[0]} LTS`,
        currentVersion: osName || `Ubuntu ${m[0]}`,
        recommendedVersion: "Ubuntu 22.04 LTS / 24.04 LTS",
        title: `Ubuntu ${m[0]} 标准支持已到期`,
        reason: `Ubuntu ${m[0]} LTS 标准安全支持已结束，如未启用 ESM 扩展支持建议升级至 22.04 或 24.04 LTS。`,
        source: "snapshot",
      });
    }
  } else if (osId === "debian" || /debian/i.test(osName)) {
    const major = Number((osVersion || osName).match(/\b(\d+)\b/)?.[1] ?? 0);
    if (major > 0 && major <= 10) {
      advisories.push({
        id: `os:debian:${major}`,
        category: "os",
        severity: "high",
        component: `Debian ${major}`,
        currentVersion: osName || `Debian ${major}`,
        recommendedVersion: "Debian 12 (Bookworm)",
        title: `Debian ${major} 已停止维护`,
        reason: `Debian ${major} 已终止安全更新，建议升级至受支持的 Debian 12。`,
        source: "snapshot",
      });
    }
  }

  // Layer B: Deep read-only firmware, microcode & middleware/container findings
  let virtLabel: string | null = null;
  if (audit) {
    const virtual = isVirtualHost(audit.virtualization, audit.productName, audit.biosVendor);
    virtLabel = virtual
      ? `虚拟机 (${audit.virtualization && audit.virtualization !== "none" ? audit.virtualization : "KVM/云主机"})`
      : "物理机";

    if (!virtual) {
      const biosYear = parseYear(audit.biosDate);
      if (biosYear && nowYear - biosYear >= 4) {
        advisories.push({
          id: `firmware:bios:${audit.biosVersion ?? biosYear}`,
          category: "firmware",
          severity: nowYear - biosYear >= 6 ? "medium" : "low",
          component: "主板 BIOS / UEFI 固件",
          currentVersion: [audit.biosVendor, audit.biosVersion, audit.biosDate].filter(Boolean).join(" · "),
          recommendedVersion: "核对服务器厂商最新 BIOS/UEFI 与 BMC 固件",
          title: `物理机 BIOS 固件发布于 ${biosYear} 年`,
          reason: `固件已超过 ${nowYear - biosYear} 年未更新，可能缺失芯片组/CPU 安全微码补丁。`,
          source: "firmware",
        });
      }
    }

    if (audit.cpuVulnerabilities.length > 0) {
      advisories.push({
        id: "firmware:cpu-vulns",
        category: "firmware",
        severity: audit.cpuVulnerabilities.length >= 3 ? "high" : "medium",
        component: "CPU 微码 / 硬件缓解",
        currentVersion: `${audit.cpuVulnerabilities.length} 项未缓解` + (audit.microcode ? `（微码 ${audit.microcode}）` : ""),
        recommendedVersion: virtual ? "在宿主机/云平台侧升级 BIOS 微码与 Hypervisor，并更新客户机内核" : "升级主板固件/CPU 微码包（intel-microcode/linux-firmware）及内核",
        title: `检测到 ${audit.cpuVulnerabilities.length} 项 CPU 硬件侧信道漏洞未缓解`,
        reason: `${audit.cpuVulnerabilities.slice(0, 4).join("；")}${virtual ? "（当前为虚拟化环境，固件/微码需由宿主机侧更新）" : ""}。`,
        source: "firmware",
      });
    }

    const seenKeys = new Set<string>();
    const cveHitComponents = new Set<string>();

    // 0. Native OS repository security advisories (Kylin KYLINSA/CVE via dnf/yum updateinfo, Ubuntu/Debian apt security)
    if (audit.osUpdates && audit.osUpdates.length > 0) {
      const grouped = new Map<string, { severity: AdvisorySeverity; pkg: string; target?: string; ids: string[]; cves: string[] }>();
      for (const u of audit.osUpdates) {
        const key = u.pkg.toLowerCase();
        const cur = grouped.get(key) ?? { severity: u.severity, pkg: u.pkg, target: u.targetVersion, ids: [], cves: [] };
        if (severityRank[u.severity] < severityRank[cur.severity]) cur.severity = u.severity;
        if (!cur.target && u.targetVersion) cur.target = u.targetVersion;
        if (!cur.ids.includes(u.advisoryId)) cur.ids.push(u.advisoryId);
        const cve = u.cveId ?? (u.advisoryId.startsWith("CVE-") ? u.advisoryId : undefined);
        if (cve && !cur.cves.includes(cve)) cur.cves.push(cve);
        grouped.set(key, cur);
      }
      const isApt = audit.osUpdateSource === "apt-security";
      for (const g of grouped.values()) {
        const isKernelPkg = /^kernel(-|$)/i.test(g.pkg);
        const advId = `osupd:${g.pkg}`;
        if (seenKeys.has(advId)) continue;
        seenKeys.add(advId);
        advisories.push({
          id: advId,
          category: isKernelPkg ? "kernel" : "base",
          severity: g.severity,
          component: g.pkg,
          currentVersion: isApt ? "存在未安装安全更新（apt-security）" : `存在未安装安全补丁（${audit.osUpdateSource ?? "updateinfo"}）`,
          recommendedVersion: osId==="windows" ? "通过 Windows Update 或 WSUS 核实并安装适用的安全更新" : g.target
            ? `${g.target}（执行 ${isApt ? `apt upgrade ${g.pkg}` : `yum update ${g.pkg}`}）`
            : isApt ? `apt upgrade ${g.pkg}` : `yum update ${g.pkg}`,
          title: osId==="windows" ? `本机缓存列出 ${g.ids.length} 项待核实的 Windows 安全更新` : `${g.pkg} 缺失 ${g.ids.length} 项发行版官方安全补丁`,
          reason: `本机软件仓库安全公告检测到待修复条目：${g.ids.slice(0, 8).join("、")}${g.ids.length > 8 ? ` 等共 ${g.ids.length} 项` : ""}。`,
          source: "package",
          cveIds: osId==="windows" ? g.cves.slice(0,8) : (g.cves.length ? g.cves : g.ids).slice(0, 8),
        });
      }
    }

    // 0b. Kylin V10 kernel build-age check (catches stale unpatched Kylin kernels even when yum updateinfo repo is offline)
    const isKylin = osId === "kylin" || osId === "kylinos" || /kylin|麒麟/i.test(osName);
    if (isKylin && audit.kernelBuiltAt) {
      const builtMs = Date.parse(audit.kernelBuiltAt);
      if (Number.isFinite(builtMs)) {
        const ageMonths = Math.floor((now.getTime() - builtMs) / (30 * 24 * 3600 * 1000));
        if (ageMonths >= 18 && !advisories.some(a => a.id === "os:kylin:v2207" || a.id === "osupd:kernel")) {
          advisories.push({
            id: `kernel:kylin:stale:${audit.kernelBuiltAt}`,
            category: "kernel",
            severity: ageMonths >= 30 ? "high" : "medium",
            component: "银河麒麟 V10 内核",
            currentVersion: `${kernel || "Kylin V10"}（构建于 ${audit.kernelBuiltAt}）`,
            recommendedVersion: "通过麒麟官方源升级最新 kernel 安全补丁包（yum update kernel）",
            title: `麒麟内核已超过 ${ageMonths} 个月未更新安全补丁`,
            reason: `当前运行内核构建日期为 ${audit.kernelBuiltAt}，已滞后 ${ageMonths} 个月；建议核对银河麒麟 V10 安全公告（KYLINSA）并升级内核补丁。`,
            source: "package",
          });
        }
      }
    }

    for (const comp of audit.components) {
      if (groupId && groupId !== "os:kylin:stale-core-pkgs" && componentKey(comp) !== groupId) continue;
      // 1. Exact structured CVE range matching from active catalog (buildtime-aware for distro backports)
      for (const cveAdv of evaluateMiddlewareCves(comp, catalog, host, vendorExclusions, pendingBackports, match)) {
        cveHitComponents.add(comp.name.toLowerCase());
        if (!seenKeys.has(cveAdv.id)) {
          seenKeys.add(cveAdv.id);
          advisories.push(cveAdv);
        }
      }
      // 2. Lifecycle (EOL) / branch checks
      const adv = evaluateMiddleware(comp, nowYear);
      if (adv && !seenKeys.has(adv.id)) {
        seenKeys.add(adv.id);
        advisories.push(adv);
      }
    }

    // 3. Stale core OS security package reminder when repo updateinfo is unavailable
    if ((!audit.osUpdates || audit.osUpdates.length === 0) && isKylin) {
      const coreNames = new Set(["openssh", "openssl", "glibc", "sudo", "curl", "polkit", "systemd"]);
      const stalePkgs: string[] = [];
      for (const c of audit.components) {
        if (c.source !== "package" || !coreNames.has(c.name.toLowerCase()) || !c.builtAt) continue;
        if (cveHitComponents.has(c.name.toLowerCase())) continue;
        const builtMs = Date.parse(c.builtAt);
        if (Number.isFinite(builtMs) && (now.getTime() - builtMs) > 24 * 30 * 24 * 3600 * 1000) {
          stalePkgs.push(`${c.name} ${c.version} (${c.builtAt})`);
        }
      }
      if (stalePkgs.length > 0) {
        advisories.push({
          id: "os:kylin:stale-core-pkgs",
          category: "base",
          severity: "low",
          component: "麒麟核心安全包",
          currentVersion: `${stalePkgs.length} 个核心包超过 2 年未更新`,
          recommendedVersion: "配置麒麟官方安全更新源并核对 KYLINSA 补丁",
          title: `检测到 ${stalePkgs.length} 个麒麟核心安全包构建于 2 年前`,
          reason: `未获取到本机 yum updateinfo 安全公告，以下核心包构建时间已超 24 个月：${stalePkgs.slice(0, 6).join("；")}。`,
          source: "package",
        });
      }
    }
  }

  const results = groupId ? advisories.filter(a => (a.componentId ?? a.id) === groupId) : advisories;
  results.sort((a, b) =>
    Number(Boolean(b.kev)) - Number(Boolean(a.kev)) ||
    severityRank[a.severity] - severityRank[b.severity] ||
    (b.cvss ?? 0) - (a.cvss ?? 0) ||
    a.component.localeCompare(b.component) || b.id.localeCompare(a.id)
  );
  const counts: Record<AdvisorySeverity, number> = { critical: 0, high: 0, medium: 0, low: 0 };
  const groups = new Map<string, HostAdvisoryGroup>();
  let highest: AdvisorySeverity | null = null;
  for (const a of results) {
    counts[a.severity]++;
    if (!highest || severityRank[a.severity] < severityRank[highest]) highest = a.severity;
    const id = a.componentId ?? a.id;
    const group = groups.get(id) ?? {
      id, component: a.component, currentVersion: a.currentVersion, category: a.category,
      severity: a.severity, kev: false, cves: 0, suggestions: 0,
    };
    if (severityRank[a.severity] < severityRank[group.severity]) group.severity = a.severity;
    if (a.kev) group.kev = true;
    if (a.componentId) group.cves++;
    else group.suggestions++;
    groups.set(id, group);
  }
  return {
    total: results.length,
    ...(pendingBackports.length ? { pendingBackports } : {}),
    ...(vendorExclusions.length ? { vendorExclusions } : {}),
    groupCount: groups.size,
    groups: [...groups.values()],
    highest,
    counts,
    topTitle: results[0]?.title ?? null,
    auditedAt: audit?.auditedAt ?? null,
    virtualization: virtLabel,
    advisories: results,
  };
}

export function summarizeHostAdvisories(...args: Parameters<typeof evaluateHostAdvisories>): HostAdvisorySummary {
  const { advisories, ...summary } = evaluateHostAdvisories(...args);
  return summary;
}
