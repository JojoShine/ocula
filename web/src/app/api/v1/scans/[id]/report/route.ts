import { NextResponse } from "next/server";
import prisma from "@/lib/prisma";
import { jsonError, requireReadSession } from "@/lib/api-auth";
import { buildScanReportMarkdown } from "@/lib/active-scanner";
import { RISK_EVIDENCE_WHERE, ELIGIBLE_FACT_WHERE } from "@/lib/fact-eligibility";

export async function GET(
  req: Request,
  context: { params: Promise<{ id: string }> }
) {
  const auth = await requireReadSession(req);
  if (!auth.ok) return auth.response;

  const { id } = await context.params;
  if (!id) return jsonError("Missing scan job id", 400);

  const job = await prisma.scanJob.findUnique({
    where: { id },
  });

  if (!job) {
    return jsonError("Scan job not found", 404);
  }

  const assets =
    job.assetIds.length > 0
      ? await prisma.asset.findMany({
          where: { id: { in: job.assetIds } },
          select: {
            id: true,
            host: true,
            serviceName: true,
            environment: true,
            exposure: true,
            scanTargetUrl: true,
          },
        })
      : [];

  const relatedFacts =
    job.assetIds.length > 0
      ? await prisma.riskFact.findMany({
          where: {
            AND: [
              ELIGIBLE_FACT_WHERE,
              {
                assetId: { in: job.assetIds },
                source: { in: ["active_probe", "both"] },
                ...(job.startedAt ? { lastSeenAt: { gte: job.startedAt } } : {}),
              },
            ],
          },
          orderBy: [{ priorityScore: "desc" }, { lastSeenAt: "desc" }],
          include: {
            asset: {
              select: { host: true },
            },
            endpoint: {
              select: { method: true, normalizedPath: true },
            },
            rule: {
              select: { code: true, remediation: true },
            },
            evidences: {
              where: RISK_EVIDENCE_WHERE,
              orderBy: [{ occurredAt: "desc" }],
              take: 1,
              select: {
                maskedResponseSnippet: true,
              },
            },
          },
        })
      : [];

  const summaryObj =
    job.summaryJson && typeof job.summaryJson === "object"
      ? (job.summaryJson as Record<string, unknown>)
      : null;
  const summaryFindings = Array.isArray(summaryObj?.findings)
    ? (summaryObj.findings as Array<Record<string, unknown>>)
    : [];

  const factFindings: Array<Record<string, unknown>> = relatedFacts.map(
    (fact) => ({
      severity: fact.severity,
      title: fact.title,
      ruleCode: fact.rule.code,
      assetHost: fact.asset.host,
      path: fact.endpoint.normalizedPath,
      method: fact.endpoint.method,
      evidenceSnippet: fact.evidences[0]?.maskedResponseSnippet ?? "",
      remediation: fact.rule.remediation,
    })
  );

  const findings = factFindings.length > 0 ? factFindings : summaryFindings;

  const jobPayload: Record<string, unknown> = {
    id: job.id,
    trigger: job.trigger,
    actor: job.actor,
    status: job.status,
    profiles: job.profiles,
    totalTargets: job.totalTargets,
    logsJson: job.logsJson,
    startedAt: job.startedAt ? job.startedAt.toISOString() : "-",
    finishedAt: job.finishedAt ? job.finishedAt.toISOString() : "-",
    requestsSent: job.requestsSent,
    findingsCount: job.findingsCount,
    newFactsCount: job.newFactsCount,
  };

  const markdown = buildScanReportMarkdown(
    jobPayload,
    assets as Array<Record<string, unknown>>,
    findings
  );

  const safeId = id.replace(/[^a-zA-Z0-9_-]/g, "_");

  return new NextResponse(markdown, {
    status: 200,
    headers: {
      "Content-Type": "text/markdown; charset=utf-8",
      "Content-Disposition": `attachment; filename="ocula-scan-report-${safeId}.md"`,
    },
  });
}
