import { NextResponse } from "next/server";
import { z } from "zod";
import prisma from "@/lib/prisma";
import { AgentModeSchema } from "@/lib/protocol";
import {
  SshAuthTypeSchema,
  buildSanitizedAuditDetail,
  sshUninstallAgent,
  validateSshUninstallParams,
} from "@/lib/agent-deploy";
import {
  jsonError,
  parseJsonBody,
  requireAdminSession,
  writeAuditLog,
} from "@/lib/api-auth";

export const runtime = "nodejs";

const SshUninstallRequestSchema = z.object({
  host: z.string().trim().min(1, "目标主机不能为空").max(253),
  port: z.coerce.number().int().min(1).max(65535).default(22),
  username: z.string().trim().min(1).max(64).default("root"),
  authType: SshAuthTypeSchema.default("password"),
  password: z.string().max(1024).optional(),
  privateKey: z.string().max(32768).optional(),
  passphrase: z.string().max(1024).optional(),
  agentId: z.string().trim().min(1).max(128).optional(),
  mode: AgentModeSchema.optional(),
});

export async function POST(req: Request) {
  const auth = requireAdminSession(req);
  if (!auth.ok) return auth.response;

  const body = await parseJsonBody(req);
  if (!body.ok) return body.response;

  const reqParsed = SshUninstallRequestSchema.safeParse(body.data);
  if (!reqParsed.success) {
    return jsonError("参数校验失败", 400, reqParsed.error.flatten());
  }

  const input = reqParsed.data;
  const uninstallValidation = validateSshUninstallParams({
    host: input.host,
    port: input.port,
    username: input.username,
    authType: input.authType,
    password: input.password,
    privateKey: input.privateKey,
    passphrase: input.passphrase,
    mode: input.mode,
  });

  if (!uninstallValidation.success) {
    return jsonError(
      "SSH 卸载参数不合法",
      400,
      uninstallValidation.error.flatten()
    );
  }

  const result = await sshUninstallAgent(uninstallValidation.data);

  let agentRevoked = false;
  if (result.ok && input.agentId) {
    const existing = await prisma.agentNode.findUnique({
      where: { id: input.agentId },
      select: { id: true, status: true },
    });
    if (existing && existing.status !== "revoked") {
      await prisma.agentNode.update({
        where: { id: existing.id },
        data: { status: "revoked" },
      });
      agentRevoked = true;
    }
  }

  // Strictly sanitized audit log: zero credentials.
  await writeAuditLog({
    actor: auth.username,
    action: "agent.ssh_uninstall",
    targetType: "agent",
    targetId: input.agentId ?? uninstallValidation.data.host,
    detailJson: buildSanitizedAuditDetail({
      host: uninstallValidation.data.host,
      port: uninstallValidation.data.port,
      username: uninstallValidation.data.username,
      authType: uninstallValidation.data.authType,
      mode: uninstallValidation.data.mode,
      agentId: input.agentId ?? null,
      ok: result.ok,
    }),
  });

  return NextResponse.json({
    ok: result.ok,
    steps: result.steps,
    agentRevoked,
    ...(result.error ? { error: result.error } : {}),
  });
}
