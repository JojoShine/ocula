import { z } from "zod";
import { secureEnrollmentRequest } from "@/lib/agent-enrollment";
import { jsonError } from "@/lib/api-auth";
import { generateAgentToken, hashAgentToken } from "@/lib/auth";
import prisma from "@/lib/prisma";

const request = z.object({
  code: z.string().max(32768).regex(/^ocula_join_[A-Za-z0-9_-]+$/),
  platform: z.enum(["windows", "linux", "darwin"]),
  mode: z.string().max(16),
}).strict();

export async function POST(req: Request) {
  if (!secureEnrollmentRequest(req)) return jsonError("请通过 HTTPS 注册。", 400);
  const reader = req.body?.getReader();
  if (!reader) return jsonError("缺少安装码");
  // Bound chunked bodies too. No agent identity exists before redemption.
  const chunks: Uint8Array[] = [];
  let size = 0;
  let body: unknown;
  try {
    while (true) {
      const chunk = await reader.read();
      if (chunk.done) break;
      size += chunk.value.length;
      if (size > 34000) {
        await reader.cancel();
        return jsonError("安装码过长", 413);
      }
      chunks.push(chunk.value);
    }
    body = JSON.parse(Buffer.concat(chunks).toString("utf8"));
  } catch {
    return jsonError("安装码格式无效");
  }
  const parsed = request.safeParse(body);
  if (!parsed.success) return jsonError("安装码格式无效");
  const { code, platform, mode } = parsed.data;
  const digest = hashAgentToken(code);
  const result = await prisma.$transaction(async tx => {
    // Consume and register in one transaction. Concurrent or replayed requests see zero rows.
    const [pending] = await tx.$queryRaw<{ name: string }[]>`
      DELETE FROM "AgentEnrollment" WHERE digest = ${digest} AND platform = ${platform}
        AND mode = ${mode} AND "expiresAt" > (clock_timestamp() AT TIME ZONE 'UTC')
      RETURNING name`;
    if (!pending) return null;
    const { token, tokenHash, tokenPrefix } = generateAgentToken();
    const agent = await tx.agentNode.create({
      data: { name: pending.name, mode, tokenHash, tokenPrefix }, select: { id: true },
    });
    await tx.auditLog.create({ data: { actor: "agent", action: "agent.enrollment.exchange",
      targetType: "agent", targetId: agent.id, detailJson: { digest, platform, mode } } });
    return { ok: true, token };
  });
  if (!result) return jsonError("安装码已使用、已过期、被撤销或平台不匹配。", 401);
  return Response.json(result, { headers: { "Cache-Control": "private, no-store" } });
}
