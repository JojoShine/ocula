import { NextResponse } from "next/server";
import { z } from "zod";
import prisma from "@/lib/prisma";
import {
  jsonError,
  parseJsonBody,
  requireAdminSession,
  writeAuditLog,
} from "@/lib/api-auth";

const PatchEndpointSchema = z.object({
  isShadow: z.boolean(),
});

export async function PATCH(
  req: Request,
  context: { params: Promise<{ id: string }> }
) {
  const auth = requireAdminSession(req);
  if (!auth.ok) return auth.response;

  const { id } = await context.params;
  if (!id) return jsonError("Missing endpoint id", 400);

  const body = await parseJsonBody(req);
  if (!body.ok) return body.response;

  const parsed = PatchEndpointSchema.safeParse(body.data);
  if (!parsed.success) {
    return jsonError(
      "Invalid endpoint update payload",
      400,
      parsed.error.flatten()
    );
  }

  const existing = await prisma.apiEndpoint.findUnique({ where: { id, resourceKind: "api" } });
  if (!existing) {
    return jsonError("Endpoint not found", 404);
  }

  const updated = await prisma.apiEndpoint.update({
    where: { id },
    data: { isShadow: parsed.data.isShadow },
  });

  await writeAuditLog({
    actor: auth.username,
    action: "endpoint.update",
    targetType: "endpoint",
    targetId: id,
    detailJson: {
      previousIsShadow: existing.isShadow,
      isShadow: updated.isShadow,
    },
  });

  return NextResponse.json({ ok: true, endpoint: updated });
}
