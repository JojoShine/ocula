import { NextResponse } from "next/server";
import prisma from "@/lib/prisma";
import {
  revealPersistentRawEvidence,
  shredPersistentRawEvidence,
  type EphemeralRawPayload,
} from "@/lib/ephemeral-vault";
import { jsonError, requireAdminSession, writeAuditLog } from "@/lib/api-auth";

function buildRequestSnippet(raw: EphemeralRawPayload): string {
  if (raw.requestSnippet && raw.requestSnippet.trim().length > 0) {
    return raw.requestSnippet;
  }
  const parts: string[] = [];
  if (raw.queryString && raw.queryString.trim().length > 0) {
    parts.push(`Query: ${raw.queryString}`);
  }
  if (raw.requestHeaders && Object.keys(raw.requestHeaders).length > 0) {
    const headerLines = Object.entries(raw.requestHeaders)
      .map(([k, v]) => `${k}: ${v}`)
      .join("\n");
    parts.push(`Headers:\n${headerLines}`);
  }
  if (raw.requestBody && raw.requestBody.trim().length > 0) {
    parts.push(`Body:\n${raw.requestBody}`);
  }
  return parts.join("\n\n");
}

function buildResponseSnippet(raw: EphemeralRawPayload): string {
  if (raw.responseSnippet && raw.responseSnippet.trim().length > 0) {
    return raw.responseSnippet;
  }
  const parts: string[] = [];
  if (raw.responseHeaders && Object.keys(raw.responseHeaders).length > 0) {
    const headerLines = Object.entries(raw.responseHeaders)
      .map(([k, v]) => `${k}: ${v}`)
      .join("\n");
    parts.push(`Headers:\n${headerLines}`);
  }
  if (raw.responseBody && raw.responseBody.trim().length > 0) {
    parts.push(
      parts.length > 0 ? `Body:\n${raw.responseBody}` : raw.responseBody
    );
  }
  return parts.join("\n\n");
}

export async function POST(
  req: Request,
  context: { params: Promise<{ id: string; evidenceId: string }> }
) {
  const auth = requireAdminSession(req);
  if (!auth.ok) return auth.response;

  const { id: factId, evidenceId } = await context.params;
  if (!factId || !evidenceId) {
    return jsonError("Missing fact id or evidence id", 400);
  }

  const evidence = await prisma.factEvidence.findFirst({
    where: {
      id: evidenceId,
      factId,
    },
    select: {
      id: true,
      factId: true,
    },
  });

  if (!evidence) {
    return jsonError("Fact evidence not found", 404);
  }

  const revealed = await revealPersistentRawEvidence(evidenceId);
  if (!revealed) {
    const notFoundMessage =
      "该证据的加密原始快照不存在、已超过保留期或已被手动销毁";
    return NextResponse.json(
      {
        error: notFoundMessage,
        available: false,
        reason: notFoundMessage,
      },
      {
        status: 404,
        headers: {
          "Cache-Control": "no-store",
        },
      }
    );
  }

  await writeAuditLog({
    actor: auth.username,
    action: "evidence.reveal_raw",
    targetType: "fact_evidence",
    targetId: evidenceId,
    detailJson: {
      factId,
      storage: revealed.storage,
      expiresAt: revealed.expiresAt,
    },
  });

  return NextResponse.json(
    {
      available: true,
      evidenceId,
      factId,
      raw: revealed.raw,
      ephemeralRaw: revealed.raw,
      requestSnippet: buildRequestSnippet(revealed.raw),
      responseSnippet: buildResponseSnippet(revealed.raw),
      expiresAt: revealed.expiresAt,
      storage: revealed.storage,
    },
    {
      status: 200,
      headers: {
        "Cache-Control": "no-store",
      },
    }
  );
}

export async function DELETE(
  req: Request,
  context: { params: Promise<{ id: string; evidenceId: string }> }
) {
  const auth = requireAdminSession(req);
  if (!auth.ok) return auth.response;

  const { id: factId, evidenceId } = await context.params;
  if (!factId || !evidenceId) {
    return jsonError("Missing fact id or evidence id", 400);
  }

  const evidence = await prisma.factEvidence.findFirst({
    where: {
      id: evidenceId,
      factId,
    },
    select: {
      id: true,
      factId: true,
    },
  });

  if (!evidence) {
    return jsonError("Fact evidence not found", 404);
  }

  const removed = await shredPersistentRawEvidence(evidenceId);

  await writeAuditLog({
    actor: auth.username,
    action: "evidence.shred_raw",
    targetType: "fact_evidence",
    targetId: evidenceId,
    detailJson: {
      factId,
      removed,
    },
  });

  return NextResponse.json(
    {
      shredded: true,
      removed,
    },
    {
      status: 200,
      headers: {
        "Cache-Control": "no-store",
      },
    }
  );
}
