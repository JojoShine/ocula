import { z } from "zod";
import { jsonError, parseJsonBody, requireAdminSession, writeAuditLog } from "@/lib/api-auth";
import { sshUpgradeAgent, upgradeRequest } from "@/lib/agent-deploy";
import { unseal } from "@/lib/ssh-monitor";
import prisma from "@/lib/prisma";

const savedDeviceUpgrade = z.object({
  agentId: z.string().trim().min(1).max(128),
  release: z.string().regex(/^\d{1,8}\.\d{1,8}\.\d{1,8}$/),
  sshDeviceId: z.string().trim().min(1).max(128),
}).strict();

export async function POST(req:Request) {
  const admin=requireAdminSession(req);
  if (!admin.ok) return admin.response;
  if (req.headers.get("sec-fetch-site")==="cross-site" || req.headers.get("content-type")?.split(";")[0]!=="application/json")
    return jsonError("仅允许站内 JSON 请求",403);
  const body=await parseJsonBody(req);
  if (!body.ok) return body.response;

  const viaDevice = savedDeviceUpgrade.safeParse(body.data);
  if (viaDevice.success) {
    const { agentId, release, sshDeviceId } = viaDevice.data;
    const [agent, device] = await Promise.all([
      prisma.agentNode.findUnique({ where: { id: agentId, status: "active" }, select: { tokenHash: true, mode: true, version: true } }),
      prisma.sshDevice.findUnique({ where: { id: sshDeviceId }, select: { id: true, name: true, host: true, port: true, username: true, authType: true, fingerprint: true, iface: true, disk: true, sealed: true } }),
    ]);
    if (!agent) return jsonError("节点不存在或已吊销", 404);
    if (!device) return jsonError("关联的 SSH 主机设备不存在", 404);
    let secret: string;
    try {
      secret = unseal({
        name: device.name, host: device.host, port: device.port,
        username: device.username, authType: device.authType as "password" | "privateKey",
        fingerprint: device.fingerprint, iface: device.iface, disk: device.disk,
      }, device.sealed);
    } catch {
      return jsonError("无法解密主机 SSH 凭据，请检查设备加密密钥或改用手工 SSH 升级", 422);
    }
    const result = await sshUpgradeAgent({
      agentId,
      release,
      host: device.host,
      port: device.port,
      username: device.username,
      authType: device.authType as "password" | "privateKey",
      ...(device.authType === "password" ? { password: secret } : { privateKey: secret }),
    }, agent, { fingerprint: device.fingerprint });
    await writeAuditLog({
      actor: admin.username, action: "agent.ssh_upgrade", targetType: "agent", targetId: agentId,
      detailJson: { from: agent.version, to: release, mode: agent.mode, ok: result.ok, sshDeviceId, host: device.host, ...(result.ok ? {} : { error: result.error }) },
    });
    return Response.json(result);
  }

  const data=upgradeRequest.safeParse(body.data);
  if (!data.success) return jsonError("请检查节点、版本及 SSH 连接参数");
  const {agentId,release}=data.data;
  const agent=await prisma.agentNode.findUnique({where:{id:agentId,status:"active"},
    select:{tokenHash:true,mode:true,version:true}});
  if (!agent) return jsonError("节点不存在或已吊销",404);
  const result=await sshUpgradeAgent(data.data,agent);
  await writeAuditLog({actor:admin.username,action:"agent.ssh_upgrade",targetType:"agent",targetId:agentId,
    detailJson:{from:agent.version,to:release,mode:agent.mode,ok:result.ok,...(result.ok?{}:{error:result.error})}});
  return Response.json(result);
}
