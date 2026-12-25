import { z } from "zod";
import { jsonError, parseJsonBody, requireAdminSession, requireReadSession } from "@/lib/api-auth";
import { changePort,portState } from "@/lib/agent-ports";
import prisma from "@/lib/prisma";

type Context={params:Promise<{id:string}>};
const select={id:true,statsJson:true,collectionPolicy:true,lastHeartbeatAt:true} as const;
export async function GET(req:Request,context:Context){
  const auth=await requireReadSession(req);
  if(!auth.ok)return auth.response;
  const {id}=await context.params;
  const node=await prisma.agentNode.findFirst({where:{id,status:"active",mode:"unified"},
    select:{...select,proxyRoutes:{select:{port:true,business:{select:{name:true}}}}}});
  if(!node)return jsonError("未找到统一 Agent",404);
  const state=portState(node);
  const rows=[...new Set([...state.ports,...state.candidates,...Object.keys(state.rules).map(Number)])].sort((a,b)=>a-b).map(port=>({
    port,active:state.ports.includes(port),candidate:state.candidates.includes(port),target:state.rules[port],
    businesses:[...new Set(node.proxyRoutes.filter(r=>r.port===port).map(r=>r.business.name))],
  }));
  const {managed,enabled,online,running,auto}=state;
  return Response.json({managed,enabled,online,running,auto,rows},{headers:{"Cache-Control":"no-store"}});
}

export async function PATCH(req:Request,context:Context){
  const auth=requireAdminSession(req);
  if(!auth.ok)return auth.response;
  if(req.headers.get("sec-fetch-site")==="cross-site" || !req.headers.get("content-type")?.startsWith("application/json"))
    return jsonError("请从管理控制台操作",403);
  const body=await parseJsonBody(req);
  if(!body.ok)return body.response;
  const data=z.object({port:z.number().int().min(1).max(65535),enabled:z.boolean()}).strict().safeParse(body.data).data;
  if(!data)return jsonError("请核对端口和采集开关",400);
  const {id}=await context.params;
  return prisma.$transaction(async tx=>{
    await tx.$queryRaw`SELECT id FROM "AgentNode" WHERE id=${id} FOR UPDATE`;
    const node=await tx.agentNode.findFirst({where:{id,status:"active",mode:"unified"},select});
    if(!node)return jsonError("未找到统一 Agent",404);
    const error=await changePort(tx,node,data.port,data.enabled,auth.username);
    return error?jsonError(error,409):Response.json({ok:true});
  });
}
