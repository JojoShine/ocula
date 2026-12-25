import { NextResponse } from "next/server";
import type { AgentNode, Prisma } from "@prisma/client";
import prisma from "./prisma";
import {
  AdminSessionPayload,
  getAdminCredentials,
  SESSION_COOKIE_NAME,
  extractBearerToken,
  hashAgentToken,
  parseCookieValue,
  verifyAgentToken,
  verifySessionToken,
} from "./auth";

export type AdminAuthResult =
  | { ok: true; session: AdminSessionPayload; username: string; isAdmin?: true }
  | { ok: false; response: NextResponse };

export type ReadAuthResult =
  | { ok: true; session: AdminSessionPayload; username: string; isAdmin: boolean }
  | { ok: false; response: NextResponse };

export type AgentAuthResult =
  | { ok: true; agent: AgentNode }
  | { ok: false; response: NextResponse };

export function jsonError(
  message: string,
  status: number = 400,
  details?: unknown
): NextResponse {
  return NextResponse.json(
    details !== undefined ? { error: message, details } : { error: message },
    { status }
  );
}

export function getSessionFromRequest(
  req: Request
): AdminSessionPayload | null {
  const cookieHeader = req.headers.get("cookie");
  const token = parseCookieValue(cookieHeader, SESSION_COOKIE_NAME);
  return verifySessionToken(token);
}

export function getAdminSessionFromRequest(req:Request) {
  const session=getSessionFromRequest(req);
  return session && !session.member && session.sub===getAdminCredentials().username ? session : null;
}

export function requireAdminSession(req: Request): AdminAuthResult {
  const session = getAdminSessionFromRequest(req);
  if (!session) {
    const member = getSessionFromRequest(req);
    if (member?.member && req.method !== "GET" && req.method !== "HEAD") {
      return {
        ok: false,
        response: jsonError("当前为只读或受限账号，无此操作权限", 403),
      };
    }
    return {
      ok: false,
      response: jsonError("Unauthorized: admin session required", 401),
    };
  }
  return {
    ok: true,
    session,
    username: session.sub,
    isAdmin: true,
  };
}

export async function requireReadSession(req: Request): Promise<ReadAuthResult> {
  const admin = getAdminSessionFromRequest(req);
  if (admin) {
    return {
      ok: true,
      session: admin,
      username: admin.sub,
      isAdmin: true,
    };
  }
  const session = getSessionFromRequest(req);
  if (session?.member) {
    const member = await prisma.incidentMember.findUnique({
      where: {
        id: session.member.memberId,
        username: session.sub,
        enabled: true,
        revision: session.member.revision,
      },
      select: { accountType: true, mustChangePassword: true },
    });
    if (member && member.accountType === "viewer" && !member.mustChangePassword) {
      return {
        ok: true,
        session,
        username: session.sub,
        isAdmin: false,
      };
    }
  }
  return {
    ok: false,
    response: jsonError("Unauthorized: session required", 401),
  };
}

export async function requireAgentAuth(req: Request): Promise<AgentAuthResult> {
  const token = extractBearerToken(req.headers.get("authorization"));
  if (!token) {
    return {
      ok: false,
      response: jsonError("Unauthorized: agent bearer token required", 401),
    };
  }

  const tokenHash = hashAgentToken(token);
  const agent = await prisma.agentNode.findUnique({
    where: { tokenHash },
  });

  if (
    !agent ||
    agent.status !== "active" ||
    !verifyAgentToken(token, agent.tokenHash)
  ) {
    return {
      ok: false,
      response: jsonError("Unauthorized: invalid or revoked agent token", 401),
    };
  }

  return { ok: true, agent };
}

export async function writeAuditLog(params: {
  actor: string;
  action: string;
  targetType: string;
  targetId: string;
  detailJson?: Prisma.InputJsonValue;
}): Promise<void> {
  try {
    await prisma.auditLog.create({
      data: {
        actor: params.actor,
        action: params.action,
        targetType: params.targetType,
        targetId: params.targetId,
        detailJson: params.detailJson ?? {},
      },
    });
  } catch (err) {
    console.error("[ocula] Failed to write audit log:", err);
  }
}

export async function parseJsonBody(
  req: Request
): Promise<{ ok: true; data: unknown } | { ok: false; response: NextResponse }> {
  try {
    const data = await req.json();
    return { ok: true, data };
  } catch {
    return { ok: false, response: jsonError("Invalid JSON request body", 400) };
  }
}
