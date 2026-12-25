import { networkMonitorKinds } from "@/lib/availability";
import { Prisma } from "@prisma/client";
import { jsonError, parseJsonBody, requireAdminSession, requireReadSession, requireAgentAuth, writeAuditLog } from "@/lib/api-auth";
import { operation } from "@/lib/diagnosis";
import prisma from "@/lib/prisma";

export async function GET(req:Request) {
  const auth = await requireReadSession(req);
  if (!auth.ok) return auth.response;
  const businessId = new URL(req.url).searchParams.get("businessId");
  if (!businessId || businessId.length>100) return jsonError("请选择业务");
  const [changes,calls] = await Promise.all([
    prisma.businessChange.findMany({where:{businessId},orderBy:{at:"desc"},take:10}),
    prisma.businessCall.findMany({where:{businessId},orderBy:{at:"desc"},take:10}),
  ]);
  return Response.json({changes,calls},{headers:{"Cache-Control":"no-store"}});
}

export async function POST(req:Request) {
  if (req.headers.get("sec-fetch-site")==="cross-site") return jsonError("不允许跨站提交",403);
  let source:string;
  let agentId:string|undefined;
  if (req.headers.has("authorization")) {
    const auth = await requireAgentAuth(req);
    if (!auth.ok) return auth.response;
    agentId=auth.agent.id;
    const allowed=(process.env.OCULA_OPERATIONS_AGENT_IDS??"").split(",").map(s=>s.trim());
    if (!allowed.includes(agentId)) return jsonError("采集源未获授权",403);
    source="agent:"+agentId;
  } else {
    const auth = requireAdminSession(req);
    if (!auth.ok) return auth.response;
    source="admin:"+auth.username;
  }
  if (req.headers.get("content-type")?.split(";")[0].trim()!=="application/json") return jsonError("请使用 JSON");
  const body = await parseJsonBody(req);
  if (!body.ok) return body.response;
  const parsed=operation.safeParse(body.data);
  if (!parsed.success) return jsonError("请核对业务、时间、版本、网络路径和调用次数");
  const data=parsed.data;
  const {businessId,kind,version}=data;
  const at=new Date(data.at);
  const now=Date.now();
  if (+at>now || +at<now-30*86400000) return jsonError("只能提交近 30 天内的记录");
  if (kind==="call") at.setUTCSeconds(0,0);
  const target=await prisma.businessSystem.findFirst({where:{id:businessId,
    ...(agentId && {agents:{some:{id:agentId,status:"active"}}})},select:{id:true}});
  if (!target) return agentId?jsonError("采集源未绑定目标业务",403):jsonError("业务不存在",404);
  try {
    let inserted:boolean;
    if (data.kind==="call") {
      const {callerId,monitorIds,requests,failures}=data;
      const caller=await prisma.businessSystem.findUnique({where:{id:callerId},select:{id:true}});
      if (!caller) return jsonError("调用方不存在");
      if (monitorIds.length) {
        const linked=await prisma.serviceMonitor.count({where:{id:{in:monitorIds},
          kind:{in:networkMonitorKinds},businesses:{some:{id:{in:[businessId,callerId]}}}}});
        if (linked!==monitorIds.length) return jsonError("路径中存在未关联的网络监控");
      }
      const key={businessId,callerId,at,version};
      const saved=await prisma.businessCall.createMany({data:[{...key,source,monitorIds,requests,failures}],skipDuplicates:true});
      inserted=!!saved.count;
      if (!inserted) {
        const old=await prisma.businessCall.findUnique({where:{businessId_at_callerId_version:key}});
        if (!old || old.requests!==requests || old.failures!==failures ||
            JSON.stringify(old.monitorIds)!==JSON.stringify(monitorIds)) return jsonError("该分钟已有不同的调用汇总",409);
      }
    } else {
      const key={businessId,at,kind,version};
      const saved=await prisma.businessChange.createMany({data:[{...key,source,summary:data.summary}],skipDuplicates:true});
      inserted=!!saved.count;
      if (!inserted) {
        const old=await prisma.businessChange.findUnique({where:{businessId_at_kind_version:key}});
        if (old?.summary!==data.summary) return jsonError("同一变更已有不同的摘要",409);
      }
    }
    if (inserted && (!agentId || kind!=="call")) await writeAuditLog({actor:source,action:"operations."+kind,
      targetType:"business",targetId:businessId,detailJson:{at:at.toISOString(),version}});
    return Response.json({ok:true,inserted});
  } catch(e) {
    if (e instanceof Prisma.PrismaClientKnownRequestError && e.code==="P2003") return jsonError("关联业务已发生变化，请刷新",409);
    throw e;
  }
}
