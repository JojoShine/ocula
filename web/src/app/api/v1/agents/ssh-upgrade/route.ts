import { jsonError, parseJsonBody, requireAdminSession, writeAuditLog } from "@/lib/api-auth";
import { sshUpgradeAgent, upgradeRequest } from "@/lib/agent-deploy";
import prisma from "@/lib/prisma";

export async function POST(req:Request) {
  const admin=requireAdminSession(req);
  if (!admin.ok) return admin.response;
  if (req.headers.get("sec-fetch-site")==="cross-site" || req.headers.get("content-type")?.split(";")[0]!=="application/json")
    return jsonError("仅允许站内 JSON 请求",403);
  const body=await parseJsonBody(req);
  if (!body.ok) return body.response;
  const data=upgradeRequest.safeParse(body.data);
  if (!data.success) return jsonError("请检查节点、版本及 SSH 连接参数");
  const {agentId,release}=data.data;
  const agent=await prisma.agentNode.findUnique({where:{id:agentId,status:"active"},
    select:{tokenHash:true,mode:true,version:true}});
  if (!agent) return jsonError("节点不存在或已吊销",404);
  const result=await sshUpgradeAgent(data.data,agent);
  await writeAuditLog({actor:admin.username,action:"agent.ssh_upgrade",targetType:"agent",targetId:agentId,
    detailJson:{from:agent.version,to:release,mode:agent.mode,ok:result.ok}});
  return Response.json(result);
}
