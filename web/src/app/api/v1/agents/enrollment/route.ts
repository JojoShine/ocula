import { randomBytes } from "node:crypto";
import { z } from "zod";
import { enrollmentSettings, enrollmentTTL, secureEnrollmentRequest } from "@/lib/agent-enrollment";
import { jsonError, parseJsonBody, requireAdminSession } from "@/lib/api-auth";
import { hashAgentToken } from "@/lib/auth";
import prisma from "@/lib/prisma";

const input = z.object({
  name: z.string().trim().min(1).max(120),
  platform: z.enum(["windows", "linux", "darwin"]),
  mode: z.enum(["unified", "sniff", "logs", "mirror", "proxy"]),
}).strict().refine(({ platform, mode }) => platform === "linux" ||
  (platform === "windows" ? mode === "unified" : !["unified", "sniff"].includes(mode)));

const unavailable = () => jsonError("请检查 HTTPS 接入地址、部署子路径和公开证书配置。", 503);
const headers = { "Cache-Control": "private, no-store" };

export async function GET(req: Request) {
  const auth = requireAdminSession(req);
  if (!auth.ok) return auth.response;
  const settings = await enrollmentSettings(req).catch(() => null);
  if (!settings) return unavailable();
  const { server, trust, dates } = settings;
  const enrolled = { status: "active", statsJson: { path: ["agentTrustDigest"], string_starts_with: "" } };
  const [total, current] = trust ? await Promise.all([
    prisma.agentNode.count({ where: enrolled }),
    prisma.agentNode.count({ where: { status: "active", statsJson: { path: ["agentTrustDigest"], equals: trust.sha256 } } }),
  ]) : [0, 0];
  return Response.json({ server, dates, fingerprint: trust?.sha256, total, current,
    profile: trust ? "ocula_ca_" + Buffer.from(JSON.stringify(trust)).toString("base64url") : undefined,
  }, { headers });
}

export async function POST(req: Request) {
  const auth = requireAdminSession(req);
  if (!auth.ok) return auth.response;
  if (!secureEnrollmentRequest(req)) return jsonError("请通过 HTTPS 生成安装码。", 400);
  const body = await parseJsonBody(req);
  if (!body.ok) return body.response;
  const parsed = input.safeParse(body.data);
  if (!parsed.success) return jsonError("请检查节点名称、平台和采集模式。");
  const settings = await enrollmentSettings(req).catch(() => null);
  if (!settings) return unavailable();
  const { server, trust } = settings;
  const expires = Date.now() + enrollmentTTL;
  const { platform, mode } = parsed.data;
  const code = "ocula_join_" + Buffer.from(JSON.stringify({
    server, platform, mode, expires, trust, key: randomBytes(32).toString("base64url"),
  })).toString("base64url");
  const digest = hashAgentToken(code);
  await prisma.$transaction([
    prisma.agentEnrollment.deleteMany({ where: { expiresAt: { lte: new Date() } } }),
    prisma.agentEnrollment.create({ data: { ...parsed.data, digest, expiresAt: new Date(expires) } }),
    prisma.auditLog.create({ data: { actor: auth.username, action: "agent.enrollment.issue",
      targetType: "agent_enrollment", targetId: digest, detailJson: parsed.data } }),
  ]);
  return Response.json({ code, expires, server, digest }, { status: 201, headers });
}

export async function DELETE(req: Request) {
  const auth = requireAdminSession(req);
  if (!auth.ok) return auth.response;
  const digest = new URL(req.url).searchParams.get("digest");
  if (!digest || !/^[0-9a-f]{64}$/.test(digest)) return jsonError("安装码标识无效");
  await prisma.$transaction([
    prisma.agentEnrollment.deleteMany({ where: { digest } }),
    prisma.auditLog.create({ data: { actor: auth.username, action: "agent.enrollment.cancel",
      targetType: "agent_enrollment", targetId: digest, detailJson: {} } }),
  ]);
  return Response.json({ ok: true }, { headers });
}
