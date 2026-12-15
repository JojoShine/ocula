import { NextResponse } from "next/server";
import type { Prisma } from "@prisma/client";
import { z } from "zod";
import prisma from "@/lib/prisma";
import { revealBatchPersistentRawEvidence } from "@/lib/ephemeral-vault";
import {
  jsonError,
  parseJsonBody,
  requireAdminSession,
  writeAuditLog,
} from "@/lib/api-auth";
import {
  buildBaselineSignatureFromFact,
  computeExpiresAtFromTtlDays,
} from "@/lib/governance";
import { RISK_EVIDENCE_WHERE, isFactEligible } from "@/lib/fact-eligibility";

const PatchFactSchema = z.object({
  status: z
    .enum(["open", "confirmed", "false_positive", "fixed", "accepted", "observing"])
    .optional(),
  assignee: z.string().trim().max(120).nullable().optional(),
  resolutionNote: z.string().trim().max(2000).nullable().optional(),
  addWhitelist: z.boolean().optional(),
  whitelistScope: z.enum(["global", "asset", "endpoint", "rule"]).optional(),
  whitelistJsonPath: z.string().trim().max(512).nullable().optional(),
  whitelistReason: z.string().trim().max(500).optional(),
  whitelistTtlDays: z.number().positive().max(3650).nullable().optional(),
});

export async function GET(
  req: Request,
  context: { params: Promise<{ id: string }> }
) {
  const auth = requireAdminSession(req);
  if (!auth.ok) return auth.response;

  const { id } = await context.params;
  if (!id) return jsonError("Missing fact id", 400);

  const fact = await prisma.riskFact.findUnique({
    where: { id },
    include: {
      asset: true,
      endpoint: {
        include: {
          sensitiveFields: {
            orderBy: [{ level: "desc" }, { hitCount: "desc" }],
          },
        },
      },
      rule: true,
      evidences: {
        where: RISK_EVIDENCE_WHERE,
        orderBy: [{ occurredAt: "desc" }],
        include: {
          agent: {
            select: {
              id: true,
              name: true,
              mode: true,
              tokenPrefix: true,
            },
          },
        },
      },
      _count: {
        select: {
          evidences: { where: RISK_EVIDENCE_WHERE },
        },
      },
    },
  });

  if (
    !fact ||
    !isFactEligible({
      excludedAt: fact.excludedAt,
      status: fact.status,
      asset: fact.asset,
      evidenceCount: fact._count.evidences,
    })
  ) {
    return jsonError("Risk fact not found", 404);
  }

  const { _count: _factCount, ...factData } = fact;
  void _factCount;

  const evidenceIds = factData.evidences.map((ev) => ev.id);
  const revealedMap = await revealBatchPersistentRawEvidence(evidenceIds);

  const factWithEphemeralFlags = {
    ...factData,
    evidences: factData.evidences.map((ev) => {
      const revealed = revealedMap.get(ev.id);
      if (revealed) {
        return {
          ...ev,
          hasEphemeralPlaintext: true,
          ephemeralAvailable: true,
          ephemeralExpiresAt: revealed.expiresAt,
          rawStorageMode: revealed.storage,
          rawPacket: revealed.raw,
        };
      }

      return {
        ...ev,
        hasEphemeralPlaintext: false,
        ephemeralAvailable: false,
        ephemeralExpiresAt: null,
        rawStorageMode: "none" as const,
        rawPacket: null,
      };
    }),
  };

  const hasAnyRawPacket = revealedMap.size > 0;
  if (hasAnyRawPacket) {
    await writeAuditLog({
      actor: auth.username,
      action: "evidence.view_raw_batch",
      targetType: "risk_fact",
      targetId: id,
      detailJson: {
        factId: id,
        revealedCount: revealedMap.size,
        evidenceIds: Array.from(revealedMap.keys()),
      },
    });
  }

  return NextResponse.json(
    {
      fact: factWithEphemeralFlags,
      sensitiveFields: fact.endpoint.sensitiveFields,
    },
    hasAnyRawPacket
      ? {
          headers: {
            "Cache-Control": "no-store",
          },
        }
      : undefined
  );
}

export async function PATCH(
  req: Request,
  context: { params: Promise<{ id: string }> }
) {
  const auth = requireAdminSession(req);
  if (!auth.ok) return auth.response;

  const { id } = await context.params;
  if (!id) return jsonError("Missing fact id", 400);

  const body = await parseJsonBody(req);
  if (!body.ok) return body.response;

  const parsed = PatchFactSchema.safeParse(body.data);
  if (!parsed.success) {
    return jsonError("Invalid fact update payload", 400, parsed.error.flatten());
  }

  const existing = await prisma.riskFact.findUnique({
    where: { id },
    include: {
      asset: { select: { inventoryExcluded: true } },
      rule: { select: { code: true } },
      endpoint: {
        include: {
          sensitiveFields: {
            select: {
              dataType: true,
              level: true,
              maxBatchCount: true,
              jsonPath: true,
            },
          },
        },
      },
      evidences: {
        where: RISK_EVIDENCE_WHERE,
        orderBy: [{ occurredAt: "desc" }],
        take: 10,
        select: {
          matchedDataTypes: true,
          matchedCount: true,
        },
      },
      _count: {
        select: {
          evidences: { where: RISK_EVIDENCE_WHERE },
        },
      },
    },
  });
  if (
    !existing ||
    !isFactEligible({
      excludedAt: existing.excludedAt,
      status: existing.status,
      asset: existing.asset,
      evidenceCount: existing._count.evidences,
    })
  ) {
    return jsonError("Risk fact not found", 404);
  }

  const data = parsed.data;
  const markingFalsePositive = data.status === "false_positive";
  const { updatedFact, createdWhitelist } = await prisma.$transaction(
    async (tx) => {
      const updated = await tx.riskFact.update({
        where: { id },
        data: {
          ...(data.status !== undefined ? { status: data.status } : {}),
          ...(markingFalsePositive
            ? {
                excludedAt: new Date(),
                excludedReason: "false_positive_marked",
              }
            : {}),
          ...(data.assignee !== undefined ? { assignee: data.assignee } : {}),
          ...(data.resolutionNote !== undefined
            ? { resolutionNote: data.resolutionNote }
            : {}),
        },
        include: {
          asset: true,
          endpoint: true,
          rule: true,
        },
      });

      let whitelist = null;
      if (data.addWhitelist) {
        const scope = data.whitelistScope ?? "endpoint";
        // Default 30-day TTL when creating a whitelist from a false-positive / fact triage
        const ttlDays =
          data.whitelistTtlDays === undefined ? 30 : data.whitelistTtlDays;
        const expiresAt = computeExpiresAtFromTtlDays(ttlDays);
        const baselineSignature = buildBaselineSignatureFromFact({
          maxAffectedRecords: existing.maxAffectedRecords,
          sensitiveFields: existing.endpoint.sensitiveFields,
          evidences: existing.evidences,
          jsonPathFilter: data.whitelistJsonPath ?? null,
        });

        whitelist = await tx.ingestWhitelist.create({
          data: {
            scope,
            assetId:
              scope === "asset" || scope === "endpoint"
                ? existing.assetId
                : null,
            endpointId: scope === "endpoint" ? existing.endpointId : null,
            ruleCode: existing.rule.code,
            jsonPath: data.whitelistJsonPath ?? null,
            reason:
              data.whitelistReason ||
              data.resolutionNote ||
              `Whitelisted from risk fact ${id}`,
            expiresAt,
            status: "active",
            ...(baselineSignature
              ? {
                  baselineSignatureJson:
                    baselineSignature as unknown as Prisma.InputJsonValue,
                }
              : {}),
          },
        });
      }

      return { updatedFact: updated, createdWhitelist: whitelist };
    }
  );

  await writeAuditLog({
    actor: auth.username,
    action: "fact.update",
    targetType: "risk_fact",
    targetId: id,
    detailJson: {
      previousStatus: existing.status,
      nextStatus: updatedFact.status,
      assignee: updatedFact.assignee,
      resolutionNote: updatedFact.resolutionNote,
      excludedAt: updatedFact.excludedAt?.toISOString() ?? null,
      excludedReason: updatedFact.excludedReason ?? null,
      whitelistId: createdWhitelist?.id ?? null,
      whitelistExpiresAt: createdWhitelist?.expiresAt?.toISOString() ?? null,
    },
  });

  return NextResponse.json({
    ok: true,
    fact: updatedFact,
    whitelist: createdWhitelist,
  });
}
