import type { Prisma } from "@prisma/client";
import prisma from "./prisma";
import { normalizePath, sanitizeJsonValue } from "./detector";
import { storePersistentRawEvidence } from "./ephemeral-vault";
import {
  ALL_SCAN_PROFILES,
  maskActiveEvidence,
  runApiReverifyProbes,
  runExposureProbes,
  runHeadersCorsProbes,
  runNucleiProbe,
  runTlsProbe,
  type ProbeFinding,
  type ProbeStats,
  type ScanProfile,
} from "./active-probes";

const globalForActiveScan = globalThis as unknown as {
  __oculaActiveScanControllers?: Map<string, AbortController>;
};

const activeScanControllers: Map<string, AbortController> =
  globalForActiveScan.__oculaActiveScanControllers ?? new Map<string, AbortController>();
globalForActiveScan.__oculaActiveScanControllers = activeScanControllers;

const VALID_PROFILE_SET = new Set<string>(ALL_SCAN_PROFILES);
const PASSIVE_LEAK_RULE_CODES = [
  "UNAUTH_SENSITIVE_PLAINTEXT",
  "SECRET_KEY_RESPONSE_LEAK",
  "EXCESSIVE_PII_EXPOSURE",
  "SHADOW_API_SENSITIVE_FLOW",
  "BULK_SENSITIVE_EXPORT",
];

interface ScanLogEntry {
  ts: string;
  level: "info" | "warn" | "error";
  assetHost?: string;
  profile?: string;
  message: string;
}

export function cancelScanJob(jobId: string): boolean {
  const controller = activeScanControllers.get(jobId);
  if (!controller) return false;
  controller.abort();
  return true;
}

export function resolveAssetScanUrl(asset: {
  host: string;
  scanTargetUrl?: string | null;
}): string {
  const candidate = asset.scanTargetUrl?.trim();
  if (candidate) {
    try {
      const parsed = new URL(candidate);
      if (parsed.protocol === "http:" || parsed.protocol === "https:") {
        return candidate.replace(/\/+$/, "");
      }
    } catch {
      // Fall back to host
    }
  }

  const rawHost = asset.host.trim();
  if (/^https?:\/\//i.test(rawHost)) {
    return rawHost.replace(/\/+$/, "");
  }

  const isLocalOrPlainPort =
    /^(localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\]|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/i.test(
      rawHost
    ) || /:(80|3000|3001|3100|3102|4000|5000|8000|8080|8888|9000)$/.test(rawHost);

  return `${isLocalOrPlainPort ? "http" : "https"}://${rawHost.replace(/\/+$/, "")}`;
}

function computePriorityScore(
  severity: string,
  inTheWild: boolean,
  exposure: string
): number {
  const base =
    severity === "critical" ? 90 : severity === "high" ? 72 : severity === "medium" ? 50 : 25;
  return Math.min(100, base + (inTheWild ? 6 : 0) + (exposure === "public" ? 4 : 0));
}

async function upsertGraphEdge(
  fromType: string,
  fromId: string,
  relation: string,
  toType: string,
  toId: string
): Promise<void> {
  const now = new Date();
  await prisma.graphEdge.upsert({
    where: {
      fromType_fromId_relation_toType_toId: { fromType, fromId, relation, toType, toId },
    },
    create: { fromType, fromId, relation, toType, toId, weight: 1, firstSeenAt: now, lastSeenAt: now },
    update: { weight: { increment: 1 }, lastSeenAt: now },
  });
}

async function persistProbeFinding(
  asset: { id: string; host: string; exposure: string },
  finding: ProbeFinding,
  observedPort: number,
  ruleMap: Map<string, { id: string; code: string; severity: string; inTheWild: boolean; mode: string; remediation: string }>
): Promise<{ created: boolean; factId: string | null }> {
  const rule = ruleMap.get(finding.ruleCode);
  if (!rule) return { created: false, factId: null };

  const now = new Date();
  const method = (finding.method || "GET").toUpperCase();
  const normalizedPath = normalizePath(finding.path || "/");

  let endpointId = finding.endpointId;
  if (!endpointId) {
    const endpoint = await prisma.apiEndpoint.upsert({
      where: {
        assetId_method_normalizedPath_observedPort: {
          assetId: asset.id,
          method,
          normalizedPath,
          observedPort,
        },
      },
      create: {
        assetId: asset.id,
        method,
        normalizedPath,
        observedPort,
        authType: "none",
        isShadow: true,
        hitCount: 1,
        firstSeenAt: now,
        lastSeenAt: now,
      },
      update: { lastSeenAt: now },
    });
    endpointId = endpoint.id;
  }

  const existing = await prisma.riskFact.findUnique({
    where: {
      assetId_endpointId_ruleId: {
        assetId: asset.id,
        endpointId,
        ruleId: rule.id,
      },
    },
  });

  if (existing && (existing.excludedAt != null || existing.status === "false_positive")) {
    return { created: false, factId: null };
  }

  const priorityScore = computePriorityScore(finding.severity, rule.inTheWild, asset.exposure);
  let factId: string;
  let created = false;

  if (existing) {
    const nextSource =
      existing.source === "passive_traffic" || existing.source === "both"
        ? "both"
        : "active_probe";
    const nextStatus = existing.status === "fixed" ? "reopened" : existing.status;
    const updated = await prisma.riskFact.update({
      where: { id: existing.id },
      data: {
        title: maskActiveEvidence(finding.title),
        severity: finding.severity,
        priorityScore,
        source: nextSource,
        status: nextStatus,
        occurrenceCount: { increment: 1 },
        reopenCount: existing.status === "fixed" ? { increment: 1 } : undefined,
        lastSeenAt: now,
      },
    });
    factId = updated.id;
  } else {
    const inserted = await prisma.riskFact.create({
      data: {
        assetId: asset.id,
        endpointId,
        ruleId: rule.id,
        title: maskActiveEvidence(finding.title),
        severity: finding.severity,
        priorityScore,
        status: rule.mode === "observe" ? "observing" : "open",
        source: "active_probe",
        occurrenceCount: 1,
        firstSeenAt: now,
        lastSeenAt: now,
      },
    });
    factId = inserted.id;
    created = true;
  }

  if (finding.upgradePassiveSource && finding.endpointId) {
    await prisma.riskFact.updateMany({
      where: {
        assetId: asset.id,
        endpointId: finding.endpointId,
        source: "passive_traffic",
        excludedAt: null,
        status: { not: "false_positive" },
        rule: { code: { in: PASSIVE_LEAK_RULE_CODES } },
      },
      data: { source: "both", lastSeenAt: now },
    });
  }

  const details = finding.evidenceDetails ?? {};
  const matchedDataTypes = Array.isArray(details.matchedDataTypes)
    ? details.matchedDataTypes.map((x) => String(x))
    : [];
  const matchedPaths = Array.isArray(details.matchedPaths)
    ? details.matchedPaths.map((x) => String(x))
    : [normalizedPath];
  const matchedCount =
    typeof details.matchedCount === "number" && details.matchedCount > 0
      ? details.matchedCount
      : 1;

  const createdEvidence = await prisma.factEvidence.create({
    data: {
      factId,
      occurredAt: now,
      httpStatus: finding.statusCode ?? 0,
      authType: "none",
      matchedDataTypes,
      matchedPaths,
      matchedCount,
      maskedRequestJson: sanitizeJsonValue({
        source: "active_probe",
        method,
        path: finding.path,
        details,
      }) as Prisma.InputJsonValue,
      maskedResponseSnippet: maskActiveEvidence(finding.evidenceSnippet),
    },
  });

  if (finding.rawSnapshot) {
    await storePersistentRawEvidence(createdEvidence.id, finding.rawSnapshot);
  }

  await upsertGraphEdge("asset", asset.id, "EXPOSES", "endpoint", endpointId);
  await upsertGraphEdge("endpoint", endpointId, "HAS_FACT", "fact", factId);

  return { created, factId };
}

export async function executeScanJob(jobId: string): Promise<void> {
  const job = await prisma.scanJob.findUnique({ where: { id: jobId } });
  if (!job) return;

  const controller = new AbortController();
  activeScanControllers.set(jobId, controller);

  const logs: ScanLogEntry[] = [];
  const log = (
    level: ScanLogEntry["level"],
    message: string,
    extra?: { assetHost?: string; profile?: string }
  ) => {
    logs.push({ ts: new Date().toISOString(), level, message, ...extra });
  };

  const stats: ProbeStats = { requestsSent: 0 };
  const severityCounts = { critical: 0, high: 0, medium: 0, low: 0 };
  const profileCounts: Record<string, number> = {};
  const findingRecords: Array<ProbeFinding & { assetId: string; assetHost: string; remediation?: string }> = [];
  let newFactsCount = 0;

  try {
    await prisma.scanJob.update({
      where: { id: jobId },
      data: { status: "running", startedAt: new Date(), errorMessage: null },
    });

    const requestedAssets = await prisma.asset.findMany({
      where: { id: { in: job.assetIds } },
    });

    const authorizedAssets = requestedAssets.filter((a) => {
      if (!a.scanAuthorized || a.inventoryExcluded) {
        log("warn", `资产未开启主动扫描授权 (scanAuthorized=false)，已严格跳过。`, {
          assetHost: a.host,
        });
        return false;
      }
      return true;
    });

    const profiles: ScanProfile[] = (
      job.profiles.length > 0 ? job.profiles : ALL_SCAN_PROFILES
    ).filter((p): p is ScanProfile => VALID_PROFILE_SET.has(p));

    const rules = await prisma.riskRule.findMany({
      where: { enabled: true },
      select: { id: true, code: true, severity: true, inTheWild: true, mode: true, remediation: true },
    });
    const ruleMap = new Map(rules.map((r) => [r.code, r]));

    log("info", `扫描启动：授权资产 ${authorizedAssets.length}/${requestedAssets.length} 个，检查项 [${profiles.join(", ")}]`);

    for (const asset of authorizedAssets) {
      if (controller.signal.aborted) break;
      const targetUrl = resolveAssetScanUrl(asset);
      const observedPort = Number(new URL(targetUrl).port);
      log("info", `开始扫描目标 ${targetUrl}`, { assetHost: asset.host });

      for (const profile of profiles) {
        if (controller.signal.aborted) break;
        let findings: ProbeFinding[] = [];

        if (profile === "exposures") {
          findings = await runExposureProbes(targetUrl, controller.signal, stats);
        } else if (profile === "headers_cors") {
          findings = await runHeadersCorsProbes(targetUrl, controller.signal, stats);
        } else if (profile === "tls") {
          findings = await runTlsProbe(targetUrl, controller.signal, stats);
        } else if (profile === "api_reverify") {
          const endpoints = await prisma.apiEndpoint.findMany({
            where: { assetId: asset.id, method: "GET", observedPort },
            orderBy: { hitCount: "desc" },
            take: 30,
            select: { id: true, method: true, normalizedPath: true },
          });
          findings = await runApiReverifyProbes(
            targetUrl,
            endpoints.map((ep) => ({
              id: ep.id,
              method: ep.method,
              pathTemplate: ep.normalizedPath,
            })),
            controller.signal,
            stats
          );
        } else if (profile === "nuclei_cve") {
          const res = await runNucleiProbe(targetUrl, controller.signal);
          findings = res.findings;
          if (res.skippedReason) {
            log("warn", res.skippedReason, { assetHost: asset.host, profile });
          }
        }

        profileCounts[profile] = (profileCounts[profile] ?? 0) + findings.length;
        for (const f of findings) {
          severityCounts[f.severity] += 1;
          const persisted = await persistProbeFinding(asset, f, observedPort, ruleMap);
          if (persisted.created) newFactsCount += 1;
          const { rawSnapshot: _rawSnapshot, ...safeFinding } = f;
          void _rawSnapshot;
          findingRecords.push({
            ...safeFinding,
            assetId: asset.id,
            assetHost: asset.host,
            remediation: ruleMap.get(f.ruleCode)?.remediation,
          });
        }

        log("info", `完成 ${profile}，命中 ${findings.length} 项风险。`, {
          assetHost: asset.host,
          profile,
        });
      }

      await prisma.asset.update({
        where: { id: asset.id },
        data: { lastScannedAt: new Date() },
      });
    }

    const finalStatus = controller.signal.aborted ? "cancelled" : "completed";
    if (finalStatus === "cancelled") {
      log("warn", "扫描任务已按请求中止。");
    } else {
      log("info", `扫描完成：共发送 ${stats.requestsSent} 次只读探测，发现 ${findingRecords.length} 项风险，新增 ${newFactsCount} 条风险事实。`);
    }

    await prisma.scanJob.update({
      where: { id: jobId },
      data: {
        status: finalStatus,
        totalTargets: authorizedAssets.length,
        requestsSent: stats.requestsSent,
        findingsCount: findingRecords.length,
        newFactsCount,
        summaryJson: {
          severityCounts,
          profileCounts,
          authorizedCount: authorizedAssets.length,
          skippedUnauthorizedCount: requestedAssets.length - authorizedAssets.length,
          findings: findingRecords.slice(0, 200),
        } as unknown as Prisma.InputJsonValue,
        logsJson: logs as unknown as Prisma.InputJsonValue,
        finishedAt: new Date(),
      },
    });
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    log("error", `扫描执行异常: ${maskActiveEvidence(message)}`);
    await prisma.scanJob.update({
      where: { id: jobId },
      data: {
        status: controller.signal.aborted ? "cancelled" : "failed",
        requestsSent: stats.requestsSent,
        findingsCount: findingRecords.length,
        newFactsCount,
        errorMessage: maskActiveEvidence(message),
        logsJson: logs as unknown as Prisma.InputJsonValue,
        finishedAt: new Date(),
      },
    });
  } finally {
    activeScanControllers.delete(jobId);
  }
}

export function launchScanJobInBackground(jobId: string): void {
  void executeScanJob(jobId).catch((err) => {
    console.error("[ocula:active-scan] background job failed:", jobId, err);
  });
}

export function buildScanReportMarkdown(
  job: Record<string, unknown>,
  assets: Array<Record<string, unknown>>,
  findings: Array<Record<string, unknown>>
): string {
  const counts = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const f of findings) {
    const sev = String(f.severity ?? "low").toLowerCase();
    if (sev === "critical") counts.critical += 1;
    else if (sev === "high") counts.high += 1;
    else if (sev === "medium") counts.medium += 1;
    else counts.low += 1;
  }

  const lines: string[] = [
    "# Ocula 模拟外部通报自查整改清单",
    "",
    "## 一、扫描任务概览",
    `- **任务 ID**：\`${String(job.id ?? "-")}\``,
    `- **触发方式 / 发起人**：${String(job.trigger ?? "manual")} / ${String(job.actor ?? "-")}`,
    `- **任务状态**：${String(job.status ?? "-")}`,
    `- **执行时间**：${String(job.startedAt ?? "-")} ~ ${String(job.finishedAt ?? "-")}`,
    `- **只读请求数 / 命中风险数 / 新增事实数**：${String(job.requestsSent ?? 0)} / ${findings.length} / ${String(job.newFactsCount ?? 0)}`,
    "",
    "## 二、扫描范围（仅限已授权资产）",
  ];

  if (assets.length === 0) {
    lines.push("- 无已授权扫描资产。");
  } else {
    for (const a of assets) {
      const host = String(a.host ?? "-");
      const url = a.scanTargetUrl ? String(a.scanTargetUrl) : resolveAssetScanUrl({ host });
      lines.push(`- \`${host}\` → ${url}（环境：${String(a.environment ?? "unknown")}，暴露面：${String(a.exposure ?? "unknown")}）`);
    }
  }

  lines.push(
    "",
    "## 三、风险级别统计",
    "| 严重程度 | 数量 |",
    "| :--- | ---: |",
    `| 严重 (Critical) | ${counts.critical} |`,
    `| 高危 (High) | ${counts.high} |`,
    `| 中危 (Medium) | ${counts.medium} |`,
    `| 低危 (Low) | ${counts.low} |`,
    "",
    "## 四、逐项风险详情与整改建议"
  );

  if (findings.length === 0) {
    lines.push("本次自查未发现风险项。");
  } else {
    findings.forEach((f, idx) => {
      const sev = String(f.severity ?? "low").toUpperCase();
      const title = String(f.title ?? f.ruleCode ?? "未命名风险");
      const ruleCode = String(f.ruleCode ?? "-");
      const target = `${String(f.assetHost ?? "")}${String(f.path ?? "/")}`;
      const snippet = maskActiveEvidence(String(f.evidenceSnippet ?? "无"));
      const remediation = String(f.remediation ?? "请结合对应安全规则基线完成访问控制收口与凭据轮换。");
      lines.push(
        `### ${idx + 1}. [${sev}] ${title}`,
        `- **规则编码**：\`${ruleCode}\``,
        `- **命中位置**：\`${String(f.method ?? "GET")} ${target}\``,
        `- **脱敏证据**：\`${snippet || "无"}\``,
        `- **整改建议**：${remediation}`,
        ""
      );
    });
  }

  return lines.join("\n");
}
