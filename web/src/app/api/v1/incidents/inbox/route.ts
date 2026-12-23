import { z } from "zod";
import { jsonError } from "@/lib/api-auth";
import { incidentAccess, incidentBody,incidentScope,denied,type IncidentUser } from "@/lib/incident-access";
import { parsePaginationParams } from "@/lib/pagination";
import prisma from "@/lib/prisma";

function scope(user:IncidentUser) {
  return {recipients:{has:user.username},incident:incidentScope(user)};
}
export async function GET(req:Request) {
  const user=await incidentAccess(req);
  if (!user) return jsonError("请重新登录",401);
  if(user.role==="viewer")return denied(user,"inbox");
  const params=new URL(req.url).searchParams;
  const where=scope(user);
  const unread=await prisma.incidentActivity.count({where:{...where,NOT:{readBy:{has:user.username}}}});
  const options={headers:{"Cache-Control":"no-store"}};
  if (params.get("summary")==="1") return Response.json({unread},options);
  const {page,pageSize}=parsePaginationParams(params,{defaultPageSize:15,maxPageSize:50});
  const [total,items]=await Promise.all([
    prisma.incidentActivity.count({where}),
    prisma.incidentActivity.findMany({where,orderBy:[{at:"desc"},{id:"desc"}],take:pageSize,skip:(page-1)*pageSize,
      select:{id:true,at:true,action:true,actor:true,incidentId:true,readBy:true,incident:{select:{businessName:true}}}}),
  ]);
  return Response.json({unread,total,rows:items.map(({readBy,...row})=>({...row,read:readBy.includes(user.username)}))},options);
}

export async function POST(req:Request) {
  const user=await incidentAccess(req);
  if (!user) return jsonError("请重新登录",401);
  if(user.role==="viewer")return denied(user,"inbox.write");
  const body=await incidentBody(req);
  if (!body.ok) return body.response;
  const parsed=z.union([
    z.object({id:z.string().min(1).max(100)}),
    z.object({all:z.literal(true)}).strict(),
  ]).safeParse(body.data);
  if (!parsed.success) return jsonError("通知编号无效");
  const filter="id" in parsed.data?{id:parsed.data.id}:{};
  await prisma.incidentActivity.updateMany({where:{...scope(user),...filter,NOT:{readBy:{has:user.username}}},
    data:{readBy:{push:user.username}}});
  return Response.json({ok:true});
}
