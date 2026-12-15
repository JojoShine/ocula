import { NextResponse } from "next/server";
import { z } from "zod";
import prisma from "@/lib/prisma";
import {
  jsonError,
  parseJsonBody,
  requireAdminSession,
  writeAuditLog,
} from "@/lib/api-auth";

const ScanTargetUrlSchema = z
  .union([z.string().trim().max(512), z.null()])
  .optional()
  .transform((val) => {
    if (val === undefined) return undefined;
    if (val === null || val === "") return null;
    return val;
  })
  .refine(
    (val) => {
      if (val === undefined || val === null) return true;
      try {
        const parsed = new URL(val);
        return parsed.protocol === "http:" || parsed.protocol === "https:";
      } catch {
        return false;
      }
    },
    { message: "scanTargetUrl 必须为合法的 http:// 或 https:// URL" }
  );

const PatchAssetSchema = z.object({
  serviceName: z.string().trim().max(120).nullable().optional(),
  environment: z.enum(["prod", "staging", "internal", "unknown"]).optional(),
  exposure: z.enum(["public", "internal", "unknown"]).optional(),
  status: z.enum(["shadow", "registered", "ignored"]).optional(),
  owner: z.string().trim().max(120).nullable().optional(),
  tags: z.array(z.string().trim().min(1).max(64)).max(50).optional(),
  scanAuthorized: z.boolean().optional(),
  scanTargetUrl: ScanTargetUrlSchema,
});

export async function PATCH(
  req: Request,
  context: { params: Promise<{ id: string }> }
) {
  const auth = requireAdminSession(req);
  if (!auth.ok) return auth.response;

  const { id } = await context.params;
  if (!id) return jsonError("Missing asset id", 400);

  const body = await parseJsonBody(req);
  if (!body.ok) return body.response;

  const parsed = PatchAssetSchema.safeParse(body.data);
  if (!parsed.success) {
    return jsonError("Invalid asset update payload", 400, parsed.error.flatten());
  }

  const existing = await prisma.asset.findUnique({ where: { id } });
  if (!existing || existing.inventoryExcluded) {
    return jsonError("Asset not found", 404);
  }

  const data = parsed.data;
  const shouldClearShadowEndpoints = data.status === "registered" && existing.status !== "registered";

  const updated = await prisma.$transaction(async (tx) => {
    const asset = await tx.asset.update({
      where: { id },
      data: {
        ...(data.serviceName !== undefined
          ? { serviceName: data.serviceName }
          : {}),
        ...(data.environment !== undefined
          ? { environment: data.environment }
          : {}),
        ...(data.exposure !== undefined ? { exposure: data.exposure } : {}),
        ...(data.status !== undefined ? { status: data.status } : {}),
        ...(data.owner !== undefined ? { owner: data.owner } : {}),
        ...(data.tags !== undefined ? { tags: data.tags } : {}),
        ...(data.scanAuthorized !== undefined
          ? { scanAuthorized: data.scanAuthorized }
          : {}),
        ...(data.scanTargetUrl !== undefined
          ? { scanTargetUrl: data.scanTargetUrl }
          : {}),
      },
      include: {
        endpoints: {
          where: { resourceKind: "api" },
          orderBy: [{ lastSeenAt: "desc" }],
        },
      },
    });

    if (shouldClearShadowEndpoints) {
      await tx.apiEndpoint.updateMany({
        where: { assetId: id, isShadow: true, resourceKind: "api" },
        data: { isShadow: false },
      });
      return tx.asset.findUniqueOrThrow({
        where: { id },
        include: {
          endpoints: {
            where: { resourceKind: "api" },
            orderBy: [{ lastSeenAt: "desc" }],
          },
        },
      });
    }

    return asset;
  });

  await writeAuditLog({
    actor: auth.username,
    action: "asset.update",
    targetType: "asset",
    targetId: id,
    detailJson: {
      changes: data,
      syncedEndpointsUnshadowed: shouldClearShadowEndpoints,
    },
  });

  return NextResponse.json({ ok: true, asset: updated });
}
