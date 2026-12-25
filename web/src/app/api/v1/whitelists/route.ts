import { optionalPagination } from "@/lib/pagination";
import { NextResponse } from "next/server";
import type { Prisma } from "@prisma/client";
import { z } from "zod";
import prisma from "@/lib/prisma";
import {
  jsonError,
  parseJsonBody,
  requireAdminSession, requireReadSession,
  writeAuditLog,
} from "@/lib/api-auth";
import {
  computeExpiresAtFromTtlDays,
  evaluateWhitelistHealth,
} from "@/lib/governance";

const BaselineSignatureSchema = z
  .object({
    maxLevel: z.enum(["L1", "L2", "L3", "L4"]).nullable().optional(),
    dataTypes: z.array(z.string().trim().min(1)).max(100).optional(),
    maxBatchCount: z.number().int().min(0).nullable().optional(),
  })
  .nullable()
  .optional();

const CreateWhitelistSchema = z
  .object({
    scope: z.enum(["global", "asset", "endpoint", "rule"]),
    assetId: z.string().trim().min(1).nullable().optional(),
    endpointId: z.string().trim().min(1).nullable().optional(),
    ruleCode: z.string().trim().min(1).max(64).nullable().optional(),
    jsonPath: z.string().trim().min(1).max(512).nullable().optional(),
    reason: z.string().trim().min(1, "reason is required").max(500),
    ttlDays: z.number().positive().max(3650).nullable().optional(),
    baselineSignatureJson: BaselineSignatureSchema,
  })
  .superRefine((val, ctx) => {
    if (val.scope === "asset" && !val.assetId) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ["assetId"],
        message: "assetId is required when scope is asset",
      });
    }
    if (val.scope === "endpoint" && !val.endpointId) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ["endpointId"],
        message: "endpointId is required when scope is endpoint",
      });
    }
    if (val.scope === "rule" && !val.ruleCode) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ["ruleCode"],
        message: "ruleCode is required when scope is rule",
      });
    }
  });

export async function GET(req: Request) {
  const auth = await requireReadSession(req);
  if (!auth.ok) return auth.response;

  const nowMs = Date.now();
  const params = new URL(req.url).searchParams;
  const {range, pagination} = await optionalPagination(params, () => prisma.ingestWhitelist.count());
  const whitelists = await prisma.ingestWhitelist.findMany({
    ...range,
    orderBy: [{ createdAt: "desc" }, { id: "asc" }],
    include: {
      asset: {
        select: {
          id: true,
          host: true,
          serviceName: true,
        },
      },
      endpoint: {
        select: {
          id: true,
          method: true,
          normalizedPath: true,
          assetId: true,
        },
      },
    },
  });

  const enriched = whitelists.map((wl) => {
    const health = evaluateWhitelistHealth(wl, nowMs);
    return {
      ...wl,
      effectiveStatus: health.effectiveStatus,
      isExpired: health.isExpired,
      isExpiringSoon: health.isExpiringSoon,
      isZombie: health.isZombie,
      remainingDays: health.remainingDays,
    };
  });

  return NextResponse.json({ whitelists: enriched, total: pagination?.total ?? enriched.length, pagination });
}

export async function POST(req: Request) {
  const auth = requireAdminSession(req);
  if (!auth.ok) return auth.response;

  const body = await parseJsonBody(req);
  if (!body.ok) return body.response;

  const parsed = CreateWhitelistSchema.safeParse(body.data);
  if (!parsed.success) {
    return jsonError("Invalid whitelist payload", 400, parsed.error.flatten());
  }

  const data = parsed.data;
  const nowMs = Date.now();
  const expiresAt = computeExpiresAtFromTtlDays(data.ttlDays, nowMs);

  const whitelist = await prisma.ingestWhitelist.create({
    data: {
      scope: data.scope,
      assetId: data.assetId ?? null,
      endpointId: data.endpointId ?? null,
      ruleCode: data.ruleCode ?? null,
      jsonPath: data.jsonPath ?? null,
      reason: data.reason,
      expiresAt,
      status: "active",
      ...(data.baselineSignatureJson !== undefined &&
      data.baselineSignatureJson !== null
        ? {
            baselineSignatureJson:
              data.baselineSignatureJson as Prisma.InputJsonValue,
          }
        : {}),
    },
    include: {
      asset: {
        select: {
          id: true,
          host: true,
          serviceName: true,
        },
      },
      endpoint: {
        select: {
          id: true,
          method: true,
          normalizedPath: true,
          assetId: true,
        },
      },
    },
  });

  await writeAuditLog({
    actor: auth.username,
    action: "whitelist.create",
    targetType: "ingest_whitelist",
    targetId: whitelist.id,
    detailJson: {
      scope: whitelist.scope,
      assetId: whitelist.assetId,
      endpointId: whitelist.endpointId,
      ruleCode: whitelist.ruleCode,
      jsonPath: whitelist.jsonPath,
      reason: whitelist.reason,
      ttlDays: data.ttlDays ?? null,
      expiresAt: whitelist.expiresAt?.toISOString() ?? null,
    },
  });

  const health = evaluateWhitelistHealth(whitelist, nowMs);
  return NextResponse.json(
    {
      ok: true,
      whitelist: {
        ...whitelist,
        effectiveStatus: health.effectiveStatus,
        isExpired: health.isExpired,
        isExpiringSoon: health.isExpiringSoon,
        isZombie: health.isZombie,
        remainingDays: health.remainingDays,
      },
    },
    { status: 201 }
  );
}
