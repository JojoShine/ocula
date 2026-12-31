import {z} from "zod";
import {requireReadSession,jsonError} from "@/lib/api-auth";
import {relationRequests,requestPath,signalRequests} from "@/lib/request-path";
import prisma from "@/lib/prisma";

const id=z.string().min(1).max(128);
const page=z.coerce.number().int().min(1).max(100000).default(1);
const query=z.union([z.object({visit:id}).strict(),z.object({signal:id,page}).strict(),
  z.object({agent:id,ip:z.string().ip(),port:z.coerce.number().int().min(1).max(65535),days:z.enum(["1","7"]),page}).strict()]);
export async function GET(req:Request){
  const auth=await requireReadSession(req);
  if(!auth.ok)return auth.response;
  const p=query.safeParse(Object.fromEntries(new URL(req.url).searchParams)).data;
  if(!p)return jsonError("请检查溯源范围",400);
  const data="visit" in p?await requestPath(prisma,p.visit):"signal" in p?await signalRequests(prisma,p.signal,p.page)
    :await relationRequests(prisma,p.agent,p.ip,p.port,p.page,Number(p.days));
  return data?Response.json(data,{headers:{"Cache-Control":"private, no-store"}}):jsonError("未找到可用记录，可能已过保留期",404);
}
