import { NextResponse } from "next/server";
import prisma from "@/lib/prisma";
import { RISK_EVIDENCE_WHERE, ELIGIBLE_FACT_WHERE } from "@/lib/fact-eligibility";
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
  const hasRequestLine = Boolean(raw.requestLine && raw.requestLine.trim().length > 0);
  const parts: string[] = [];
  if (hasRequestLine) {
    parts.push(raw.requestLine!.trim());
  }
  if (
    raw.queryString &&
    raw.queryString.trim().length > 0 &&
    !raw.requestLine?.includes("?")
  ) {
    parts.push(`Query: ${raw.queryString}`);
  }
  if (raw.requestHeaders && Object.keys(raw.requestHeaders).length > 0) {
    const headerLines = Object.entries(raw.requestHeaders)
      .map(([k, v]) => `${k}: ${v}`)
      .join("\n");
    parts.push(hasRequestLine ? headerLines : `Headers:\n${headerLines}`);
  }
  if (raw.requestBody && raw.requestBody.trim().length > 0) {
    parts.push(hasRequestLine ? `\n${raw.requestBody}` : `Body:\n${raw.requestBody}`);
  }
  return hasRequestLine ? parts.join("\n") : parts.join("\n\n");
}

function buildResponseSnippet(raw: EphemeralRawPayload): string {
  if (raw.responseSnippet && raw.responseSnippet.trim().length > 0) {
    return raw.responseSnippet;
  }
  const hasStatus = typeof raw.responseStatus === "number" && raw.responseStatus > 0;
  const parts: string[] = [];
  if (hasStatus) {
    parts.push(`HTTP/1.1 ${raw.responseStatus}`);
  }
  if (raw.responseHeaders && Object.keys(raw.responseHeaders).length > 0) {
    const headerLines = Object.entries(raw.responseHeaders)
      .map(([k, v]) => `${k}: ${v}`)
      .join("\n");
    parts.push(hasStatus ? headerLines : `Headers:\n${headerLines}`);
  }
  if (raw.responseBody && raw.responseBody.trim().length > 0) {
    if (hasStatus) {
      parts.push(`\n${raw.responseBody}`);
    } else {
      parts.push(
        parts.length > 0 ? `Body:\n${raw.responseBody}` : raw.responseBody
      );
    }
  }
  return hasStatus ? parts.join("\n") : parts.join("\n\n");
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
      ...RISK_EVIDENCE_WHERE,
      // External captures always go through the endpoint scope and projection checks.
      fact: {...ELIGIBLE_FACT_WHERE,source:{not:"external"}},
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
