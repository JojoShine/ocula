import { NextResponse } from "next/server";
import { z } from "zod";
import prisma from "@/lib/prisma";
import { generateAgentToken } from "@/lib/auth";
import {
  SshAuthTypeSchema,
  buildSanitizedAuditDetail,
  sshDeployAgent,
  validateSshDeployParams,
} from "@/lib/agent-deploy";
import { AgentModeSchema } from "@/lib/protocol";
import {
  jsonError,
  parseJsonBody,
  requireAdminSession,
  writeAuditLog,
} from "@/lib/api-auth";

export const runtime = "nodejs";

const SshDeployRequestSchema = z.object({
  name: z.string().trim().min(1, "Agent 名称不能为空").max(120),
  host: z.string().trim().min(1, "目标主机不能为空").max(253),
  port: z.coerce.number().int().min(1).max(65535).default(22),
  username: z.string().trim().min(1).max(64).default("root"),
  authType: SshAuthTypeSchema.default("password"),
  password: z.string().max(1024).optional(),
  privateKey: z.string().max(32768).optional(),
  passphrase: z.string().max(1024).optional(),
  mode: AgentModeSchema.default("sniff"),
  iface: z.string().trim().max(32).optional(),
  ports: z.string().trim().max(128).optional(),
  listen: z.string().trim().max(64).optional(),
  target: z.string().trim().max(512).optional(),
  serverUrl: z.string().trim().min(1, "回连控制台地址不能为空").max(512),
});

export async function POST(req: Request) {
  const auth = requireAdminSession(req);
  if (!auth.ok) return auth.response;

  const body = await parseJsonBody(req);
  if (!body.ok) return body.response;

  const reqParsed = SshDeployRequestSchema.safeParse(body.data);
  if (!reqParsed.success) {
    return jsonError("参数校验失败", 400, reqParsed.error.flatten());
  }

  const input = reqParsed.data;
  const { token, tokenHash, tokenPrefix } = generateAgentToken();

  // Validate SSH & agent config parameters strictly before touching DB.
  const deployValidation = validateSshDeployParams({
    host: input.host,
    port: input.port,
    username: input.username,
    authType: input.authType,
    password: input.password,
    privateKey: input.privateKey,
    passphrase: input.passphrase,
    serverUrl: input.serverUrl,
    token,
    mode: input.mode,
    iface: input.iface || undefined,
    ports: input.ports || undefined,
    listen: input.listen || undefined,
    target: input.target || undefined,
  });

  if (!deployValidation.success) {
    return jsonError(
      "SSH 部署参数不合法",
      400,
      deployValidation.error.flatten()
    );
  }

  const agent = await prisma.agentNode.create({
    data: {
      name: input.name,
      mode: input.mode,
      tokenHash,
      tokenPrefix,
      status: "active",
    },
    select: {
      id: true,
      name: true,
      tokenPrefix: true,
      mode: true,
      version: true,
      status: true,
      lastHeartbeatAt: true,
      statsJson: true,
      createdAt: true,
    },
  });

  const result = await sshDeployAgent(deployValidation.data);

  let finalStatus = agent.status;
  if (!result.ok) {
    try {
      await prisma.agentNode.update({
        where: { id: agent.id },
        data: { status: "revoked" },
      });
      finalStatus = "revoked";
    } catch {
      // Keep original deploy error if revoke fails.
    }
  }

  // Strictly sanitized audit log: zero credentials or plaintext token.
  await writeAuditLog({
    actor: auth.username,
    action: "agent.ssh_deploy",
    targetType: "agent",
    targetId: agent.id,
    detailJson: buildSanitizedAuditDetail({
      host: deployValidation.data.host,
      port: deployValidation.data.port,
      username: deployValidation.data.username,
      authType: deployValidation.data.authType,
      mode: deployValidation.data.mode,
      agentId: agent.id,
      agentName: agent.name,
      ok: result.ok,
    }),
  });

  return NextResponse.json({
    ok: result.ok,
    agent: { ...agent, status: finalStatus, online: false },
    steps: result.steps,
    ...(result.error ? { error: result.error } : {}),
  });
}
