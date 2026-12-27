import { NextResponse } from "next/server";
import { z } from "zod";
import prisma from "@/lib/prisma";
import { scheduleVersionReview } from "@/lib/review-precompute";
import { jsonError, parseJsonBody, requireAdminSession, requireReadSession, writeAuditLog } from "@/lib/api-auth";
import { hostSnapshot, type HostSystem } from "@/lib/host-metrics";
import { evaluateHostAdvisories, parseSoftwareAudit, summarizeHostAdvisories, type AdvisorySeverity, type HostSoftwareAudit } from "@/lib/host-advisories";
import { advisoryCatalogSchema, BUNDLED_CATALOG, mergeCatalogs } from "@/lib/cve-catalog";
import { loadActiveCatalog } from "@/lib/cve-catalog-store";
import { cveSyncProgress, isCveSyncRunning, syncLiveCveCatalog } from "@/lib/cve-sync";
import vendorSnapshot from "@/lib/host-vendor-advisories.json";
import { auditHostSoftware } from "@/lib/host-software-audit";
import { buildPaginationMeta, parsePaginationParams } from "@/lib/pagination";
import { activeHost } from "../host-query";

export const runtime = "nodejs";

const sevRank: Record<AdvisorySeverity, number> = { critical: 0, high: 1, medium: 2, low: 3 };

async function groupDetails(params: URLSearchParams) {
  const hostId = params.get("hostId") ?? "";
  const group = params.get("group");
  if (!/^(ssh|agent)-[\w-]{1,64}$/.test(hostId) || !group || group.length > 512) {
    return jsonError("请指定主机和版本分组。");
  }
  const id = hostId.slice(hostId.indexOf("-") + 1);
  let host: HostSystem;
  let audit: HostSoftwareAudit | null;
  if (hostId.startsWith("ssh-")) {
    const device = await prisma.sshDevice.findUnique({ where: { id }, select: { snapshot: true, softwareAudit: true } });
    if (!device) return jsonError("主机不存在。", 404);
    host = (device.snapshot ?? {}) as HostSystem;
    audit = parseSoftwareAudit(device.softwareAudit);
  } else {
    const agent = await prisma.agentNode.findFirst({ where: { ...activeHost, id }, select: { statsJson: true } });
    const stats = agent?.statsJson as Record<string, unknown> | undefined;
    const snapshot = hostSnapshot(stats ?? null);
    if (!snapshot) return jsonError("主机不存在或暂无快照。", 404);
    host = snapshot;
    audit = parseSoftwareAudit(stats?.softwareAudit);
  }
  const { catalog } = await loadActiveCatalog();
  const { advisories } = evaluateHostAdvisories(host, audit, new Date(), catalog, group);
  if (!advisories.length) return jsonError("此分组已变化，请刷新主机列表。", 404);
  const { page } = parsePaginationParams(params);
  const pagination = buildPaginationMeta(advisories.length, page, 10);
  const start = (pagination.page - 1) * pagination.pageSize;
  return NextResponse.json({ rows: advisories.slice(start, start + pagination.pageSize), pagination },
    { headers: { "Cache-Control": "no-store" } });
}

export async function GET(req: Request) {
  const auth = await requireReadSession(req);
  if (!auth.ok) return auth.response;

  const searchParams = new URL(req.url).searchParams;
  if (searchParams.get("syncStatus") === "1") {
    const cve = await prisma.hostAdvisoryCatalog.findUnique({
      where: { id: 1 },
      select: { lastSyncAt: true, lastSyncStatus: true, lastSyncDetails: true, lastSyncError: true, syncIntervalHours: true, autoSync: true },
    });
    return NextResponse.json({ ...cveSyncProgress(), cve }, { headers: { "Cache-Control": "no-store" } });
  }
  if (searchParams.get("export") === "catalog") {
    const admin = requireAdminSession(req);
    if (!admin.ok) return admin.response;
    const { catalog } = await loadActiveCatalog();
    return NextResponse.json(catalog, { headers: {
      "Cache-Control": "no-store", "Content-Disposition": 'attachment; filename="ocula-catalog.json"',
    } });
  }
  if (searchParams.has("group") || searchParams.has("hostId")) return groupDetails(searchParams);
  const kw = (searchParams.get("q") ?? "").trim().toLowerCase();
  const [catalogState, sshRows, agentRows] = await Promise.all([
    loadActiveCatalog(),
    prisma.sshDevice.findMany({
      orderBy: [{ name: "asc" }, { id: "asc" }],
      select: {
        id: true, name: true, host: true, port: true, paused: true, lastError: true,
        hostTags: true, snapshot: true, softwareAudit: true,
      },
    }),
    prisma.agentNode.findMany({
      where: activeHost,
      orderBy: [{ name: "asc" }, { id: "asc" }],
      select: { id: true, name: true, version: true, hostTags: true, statsJson: true },
    }),
  ]);

  const { catalog, custom } = catalogState;
  const now = new Date();
  function review(host: HostSystem, audit: HostSoftwareAudit | null) {
    const { advisories, ...summary } = evaluateHostAdvisories(host, audit, now, catalog);
    const matches = !!kw && (advisories.some(a =>
      [a.component, a.title, a.currentVersion, a.reason, ...(a.cveIds ?? [])].some(value => value.toLowerCase().includes(kw)))
      || summary.pendingBackports?.some(p => p.cveIds.some(id => id.toLowerCase().includes(kw)))
      || summary.vendorExclusions?.some(x => x.cveId.toLowerCase().includes(kw)));
    return { summary, matches, hasCve: advisories.some(a => a.cveIds?.length) };
  }
  const rows = [
    ...sshRows.map(d => {
      const snap = (d.snapshot ?? {}) as HostSystem;
      const audit = parseSoftwareAudit(d.softwareAudit);
      return {
        id: "ssh-" + d.id,
        sshId: d.id,
        canAudit: !d.paused,
        paused: d.paused,
        lastError: d.lastError,
        name: d.name,
        host: d.host,
        source: "SSH · " + d.host,
        tags: d.hostTags,
        osId: snap.osId ?? "",
        osName: snap.osName ?? "",
        osVersion: snap.osVersion ?? "",
        kernel: snap.kernel ?? "",
        audit,
        ...review(snap, audit),
      };
    }),
    ...agentRows.flatMap(a => {
      const statsObj = (a.statsJson ?? {}) as { host?: unknown; hostReceivedAt?: unknown; softwareAudit?: unknown };
      const snap = hostSnapshot(statsObj);
      if (!snap) return [];
      const audit = parseSoftwareAudit(statsObj.softwareAudit);
      return [{
        id: "agent-" + a.id,
        sshId: null as string | null,
        canAudit: false,
        paused: false,
        lastError: null as string | null,
        name: a.name,
        host: snap.interfaceIp ?? a.name,
        source: "探针 v" + (a.version ?? "—") + (snap.interfaceIp ? " · " + snap.interfaceIp : ""),
        tags: a.hostTags,
        osId: snap.osId ?? "",
        osName: snap.osName ?? "",
        osVersion: snap.osVersion ?? "",
        kernel: snap.kernel ?? "",
        audit,
        ...review(snap, audit),
      }];
    }),
  ].sort((a, b) => {
    const ra = a.summary.highest ? sevRank[a.summary.highest] : 9;
    const rb = b.summary.highest ? sevRank[b.summary.highest] : 9;
    return ra - rb || b.summary.total - a.summary.total || a.name.localeCompare(b.name);
  });

  const stats = {
    hostsTotal: rows.length,
    hostsWithRisk: rows.filter(r => r.summary.total > 0).length,
    criticalHighHosts: rows.filter(r => r.summary.highest === "critical" || r.summary.highest === "high").length,
    firmwareHosts: rows.filter(r => r.summary.groups.some(a => a.category === "firmware")).length,
    middlewareHosts: rows.filter(r => r.summary.groups.some(a => a.category === "middleware" || a.category === "container")).length,
    cveHosts: rows.filter(r => r.hasCve).length,
    auditedHosts: rows.filter(r => Boolean(r.audit)).length,
  };

  const filterMode = searchParams.get("filter") ?? "all";
  const category = searchParams.get("category") ?? "";
  const filtered = rows.filter(r => {
    if (filterMode === "risk" && r.summary.total === 0) return false;
    if (filterMode === "high" && r.summary.highest !== "critical" && r.summary.highest !== "high") return false;
    if (filterMode === "cve" && !r.hasCve) return false;
    if (filterMode === "firmware" && !r.summary.groups.some(a => a.category === "firmware")) return false;
    if (filterMode === "middleware" && !r.summary.groups.some(a => a.category === "middleware" || a.category === "container")) return false;
    if (category && !r.summary.groups.some(a => a.category === category)) return false;
    if (kw && !r.matches) {
      const hay = [
        r.name, r.host, r.osName, r.kernel, ...r.tags,
        ...(r.audit?.components.flatMap(c => [c.name, c.version, c.detail ?? ""]) ?? []),
      ].join(" ").toLowerCase();
      if (!hay.includes(kw)) return false;
    }
    return true;
  });
  const { page, pageSize } = parsePaginationParams(searchParams, { defaultPageSize: 10, maxPageSize: 50 });
  const pagination = buildPaginationMeta(filtered.length, page, pageSize);
  const pagedRows = filtered.slice((pagination.page - 1) * pagination.pageSize, pagination.page * pagination.pageSize);

  return NextResponse.json({
    catalog: {
      vendorSources: [
        { name: "Tomcat 9", url: vendorSnapshot.sources.tomcat, checkedAt: catalog.vendor?.tomcat?.checkedAt },
        { name: "curl", url: vendorSnapshot.sources.curl, checkedAt: catalog.vendor?.curl?.checkedAt },
        { name: "麒麟 V10 SP3", url: vendorSnapshot.sources.kylin, checkedAt: catalog.vendor?.kylin?.checkedAt },
        { name: "CentOS 7", url: vendorSnapshot.sources.errata },
      ].map(s => ({ ...s, snapshot: vendorSnapshot.snapshot })),
      version: catalog.version,
      updatedAt: catalog.updatedAt,
      sources: catalog.sources,
      cveCount: catalog.cves.length,
      kevCount: catalogState.kevCount,
      custom,
      autoSync: catalogState.autoSync,
      syncIntervalHours: catalogState.syncIntervalHours,
      lastSyncAt: catalogState.lastSyncAt,
      lastSyncStatus: catalogState.lastSyncStatus,
      lastSyncError: catalogState.lastSyncError,
      lastSyncDetails: catalogState.lastSyncDetails,
      syncing: catalogState.syncing,
    },
    stats,
    pagination,
    rows: pagedRows.map(({ matches, hasCve, ...row }) => row),
  }, { headers: { "Cache-Control": "no-store" } });
}

const postSchema = z.discriminatedUnion("action", [
  z.object({ action: z.literal("auditOne"), id: z.string().min(1).max(64) }).strict(),
  z.object({ action: z.literal("auditAll") }).strict(),
  z.object({ action: z.literal("importCatalog"), catalog: advisoryCatalogSchema }).strict(),
  z.object({ action: z.literal("syncOnline"), background: z.boolean().optional() }).strict(),
  z.object({ action: z.literal("syncOsv") }).strict(),
  z.object({
    action: z.literal("updateSchedule"),
    autoSync: z.boolean(),
    syncIntervalHours: z.number().int().min(6).max(168),
  }).strict(),
  z.object({ action: z.literal("resetCatalog") }).strict(),
]);

export async function POST(req: Request) {
  const auth = requireAdminSession(req);
  if (!auth.ok) return auth.response;
  if (!req.headers.get("content-type")?.startsWith("application/json") || req.headers.get("sec-fetch-site") === "cross-site") {
    return jsonError("请从管理控制台操作。", 403);
  }
  const body = await parseJsonBody(req);
  if (!body.ok) return body.response;
  const parsed = postSchema.safeParse(body.data);
  if (!parsed.success) return jsonError("请检查盘点参数或 CVE 规则包 JSON 格式。");
  const cmd = parsed.data;

  if ((cmd.action === "importCatalog" || cmd.action === "resetCatalog") && isCveSyncRunning()) {
    return jsonError("在线同步进行中，请稍后再更换漏洞库", 409);
  }

  if (cmd.action === "importCatalog") {
    const { catalog } = await loadActiveCatalog();
    const imported = { ...cmd.catalog, vendor: { ...catalog.vendor, ...cmd.catalog.vendor } };
    const merged = mergeCatalogs(BUNDLED_CATALOG, imported);
    await prisma.hostAdvisoryCatalog.upsert({
      where: { id: 1 },
      create: { id: 1, version: cmd.catalog.version, source: cmd.catalog.sources.join(" / "), payload: imported },
      update: { version: cmd.catalog.version, source: cmd.catalog.sources.join(" / "), payload: imported },
    });
    scheduleVersionReview();
    await writeAuditLog({
      actor: auth.username, action: "device.catalog.import", targetType: "hostAdvisoryCatalog", targetId: "1",
      detailJson: { version: cmd.catalog.version, importedCves: cmd.catalog.cves.length, totalCves: merged.cves.length },
    });
    return NextResponse.json({ ok: true, version: merged.version, cveCount: merged.cves.length });
  }

  if (cmd.action === "resetCatalog") {
    await prisma.hostAdvisoryCatalog.deleteMany({ where: { id: 1 } });
    scheduleVersionReview();
    await writeAuditLog({
      actor: auth.username, action: "device.catalog.reset", targetType: "hostAdvisoryCatalog", targetId: "1",
    });
    return NextResponse.json({ ok: true, version: BUNDLED_CATALOG.version, cveCount: BUNDLED_CATALOG.cves.length });
  }

  if (cmd.action === "updateSchedule") {
    await prisma.hostAdvisoryCatalog.upsert({
      where: { id: 1 },
      create: {
        id: 1,
        version: BUNDLED_CATALOG.version,
        source: BUNDLED_CATALOG.sources.join(" / "),
        payload: BUNDLED_CATALOG,
        autoSync: cmd.autoSync,
        syncIntervalHours: cmd.syncIntervalHours,
      },
      update: {
        autoSync: cmd.autoSync,
        syncIntervalHours: cmd.syncIntervalHours,
      },
    });
    scheduleVersionReview();
    await writeAuditLog({
      actor: auth.username, action: "device.catalog.schedule", targetType: "hostAdvisoryCatalog", targetId: "1",
      detailJson: { autoSync: cmd.autoSync, syncIntervalHours: cmd.syncIntervalHours },
    });
    return NextResponse.json({ ok: true, autoSync: cmd.autoSync, syncIntervalHours: cmd.syncIntervalHours });
  }

  if (cmd.action === "syncOnline" || cmd.action === "syncOsv") {
    const background = cmd.action === "syncOnline" && cmd.background;
    if (background && isCveSyncRunning()) return NextResponse.json(cveSyncProgress(), { status: 202 });
    const job = syncLiveCveCatalog().then(async res => {
      await writeAuditLog({
        actor: auth.username, action: "device.catalog.syncOnline", targetType: "hostAdvisoryCatalog", targetId: "1",
        detailJson: {
          ok: res.ok,
          nvdComponents: res.nvdComponents,
          vendorUpdated: res.vendorUpdated,
          nvdRules: res.nvdRules,
          osvRules: res.osvRules,
          kevCount: res.kevCount,
          cveCount: res.cveCount,
        },
      });
      return res;
    });
    if (background) {
      void job.catch(() => console.warn("[ocula] catalog sync or audit failed"));
      return NextResponse.json(cveSyncProgress(), { status: 202 });
    }
    const res = await job;
    if (!res.ok) return jsonError(res.error ?? "在线漏洞库同步失败", 502);
    return NextResponse.json(res);
  }

  if (cmd.action === "auditOne") {
    const rawId = cmd.id.startsWith("ssh-") ? cmd.id.slice(4) : cmd.id;
    const device = await prisma.sshDevice.findUnique({ where: { id: rawId } });
    if (!device) return jsonError("SSH 主机不存在。", 404);
    try {
      const { catalog } = await loadActiveCatalog();
      const audit = await auditHostSoftware({
        name: device.name, host: device.host, port: device.port,
        username: device.username, authType: device.authType as "password" | "privateKey",
        fingerprint: device.fingerprint, iface: device.iface, disk: device.disk,
      }, device.sealed);
      await prisma.sshDevice.update({ where: { id: device.id }, data: { softwareAudit: audit } });
      scheduleVersionReview();
      await writeAuditLog({
        actor: auth.username, action: "device.audit", targetType: "sshDevice", targetId: device.id,
        detailJson: { status: "ok", components: audit.components.length, virtualization: audit.virtualization },
      });
      const summary = summarizeHostAdvisories((device.snapshot ?? {}) as HostSystem, audit, new Date(), catalog);
      return NextResponse.json({ ok: true, audit, summary });
    } catch (e) {
      await writeAuditLog({
        actor: auth.username, action: "device.audit", targetType: "sshDevice", targetId: device.id,
        detailJson: { status: "failed" },
      });
      return jsonError(e instanceof Error ? e.message : "深度盘点失败，请检查主机连通性。", 422);
    }
  }

  // Batch read-only audit across active SSH devices (concurrency = 4)
  const devices = await prisma.sshDevice.findMany({ where: { paused: false }, orderBy: [{ name: "asc" }], take: 60 });
  let audited = 0;
  let failed = 0;
  const failedHosts: string[] = [];
  let idx = 0;
  async function worker() {
    while (true) {
      const i = idx++;
      if (i >= devices.length) break;
      const d = devices[i];
      try {
        const audit = await auditHostSoftware({
          name: d.name, host: d.host, port: d.port,
          username: d.username, authType: d.authType as "password" | "privateKey",
          fingerprint: d.fingerprint, iface: d.iface, disk: d.disk,
        }, d.sealed);
        await prisma.sshDevice.update({ where: { id: d.id }, data: { softwareAudit: audit } });
        audited++;
      } catch {
        failed++;
        failedHosts.push(`${d.name} (${d.host})`);
      }
    }
  }
  await Promise.all(Array.from({ length: Math.min(4, Math.max(1, devices.length)) }, worker));
  if (audited) scheduleVersionReview();
  await writeAuditLog({
    actor: auth.username, action: "device.auditAll", targetType: "sshDevice", targetId: "all",
    detailJson: { total: devices.length, audited, failed },
  });
  return NextResponse.json({ ok: true, total: devices.length, audited, failed, failedHosts: failedHosts.slice(0, 10) });
}
