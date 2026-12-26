import {archiveQuery,readCapture,saveCapture} from "@/lib/log-archive";
import {z} from "zod";
import {jsonError,parseJsonBody,requireAdminSession,requireAgentAuth} from "@/lib/api-auth";
import {allowed,associate,deliverEvidence,evidence,metric,pendingEvidence,requestEvidence} from "@/lib/log-evidence";
import prisma from "@/lib/prisma";

const query=z.object({agentId:z.string().min(1).max(100),metric}).strict();
const answer=z.object({id:z.string().uuid(),items:evidence}).strict();

export async function POST(req:Request){
  if((req.headers.get("x-forwarded-proto")??new URL(req.url).protocol.replace(":",""))!=="https" ||
     req.headers.get("sec-fetch-site")==="cross-site" || req.headers.get("content-type")?.split(";")[0]!=="application/json")
    return jsonError("请通过 HTTPS 控制台查看",403);
  if(Number(req.headers.get("content-length"))>800000)return jsonError("超出读取限制",413);
  if(req.headers.has("authorization")){
    const auth=await requireAgentAuth(req);
    if(!auth.ok)return auth.response;
    const body=await parseJsonBody(req);
    if(!body.ok)return body.response;
    if(body.data && typeof body.data==="object" && "alertId" in body.data)return saveCapture(auth.agent.id,body.data);
    const result=answer.safeParse(body.data);
    if(!result.success)return jsonError("日志格式错误",400);
    if(auth.agent.mode!=="unified" || !deliverEvidence(auth.agent.id,auth.agent.collectionPolicy,result.data.id,result.data.items))
      return jsonError("请求已失效",409);
    return Response.json({ok:true});
  }
  const auth=requireAdminSession(req);
  if(!auth.ok)return auth.response;
  const body=await parseJsonBody(req);
  if(!body.ok)return body.response;
  const archive=archiveQuery.safeParse(body.data);
  if(archive.success)return readCapture(auth.username,archive.data);
  const input=query.safeParse(body.data);
  if(!input.success)return jsonError("请选择支持的日志类型",400);
  const {agentId,metric:key}=input.data;
  const agent=await prisma.agentNode.findUnique({where:{id:agentId},select:{
    status:true,mode:true,statsJson:true,lastHeartbeatAt:true,collectionPolicy:true}});
  if(!agent || agent.status!=="active" || agent.mode!=="unified" || !allowed(agent.collectionPolicy,key))
    return jsonError("该节点未授权此日志来源",403);
  if(!agent.lastHeartbeatAt || Date.now()-agent.lastHeartbeatAt.getTime()>120000 ||
    !z.object({logEvidence:z.literal(true)}).safeParse(agent.statsJson).success)
    return jsonError("请确认 Agent 在线并已在主机端开启明文查看",409);
  if(pendingEvidence(agentId,agent.collectionPolicy))return jsonError("该主机已有查询，请稍后再试",409);
  await prisma.auditLog.create({data:{actor:auth.username,action:"agent.logEvidence",targetType:"agent",targetId:agentId,detailJson:{metric:key}}});
  const pending=requestEvidence(agentId,key,req.signal);
  if(!pending)return jsonError("该主机已有查询，请稍后再试",409);
  const items=await pending;
  if(items===undefined)return jsonError("等待 Agent 超时，请检查节点状态后重试",504);
  if(!items)return jsonError("无法读取该来源，请检查日志路径和权限",409);
  const routes=await prisma.proxyRoute.findMany({where:{agentId},select:{port:true,host:true,publicPrefix:true,business:{select:{name:true}}}});
  return Response.json({items:items.map(item=>({...item,routes:associate(item,key,routes)}))},
    {headers:{"Cache-Control":"private, no-store","X-Content-Type-Options":"nosniff"}});
}
