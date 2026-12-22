import {z} from "zod";
import {jsonError} from "@/lib/api-auth";
import {extractBearerToken} from "@/lib/auth";
import {active,digest,eligible,guardBody,policy} from "@/lib/ip-guard";
import prisma from "@/lib/prisma";

const sync=z.object({host:z.string().min(1).max(253),firewall:z.boolean(),
  applied:z.string().regex(/^[a-f0-9]{64}$/).nullable()}).strict();

export async function POST(req:Request){
  const token=extractBearerToken(req.headers.get("authorization"));
  if(!token||!/^ocula_guard_[a-f0-9]{64}$/.test(token))return jsonError("入口凭据无效",401);
  const input=sync.safeParse(await guardBody(req)).data;
  if(!input)return jsonError("同步参数无效");
  const {host,firewall,applied}=input;
  const now=new Date();
  const where={host,tokenHash:digest(token),asset:eligible};
  const site=await prisma.guardSite.findFirst({where,select:{entries:{where:active(now)}}});
  if(!site)return jsonError("入口凭据或站点无效",403);
  const result=policy(site.entries,now);
  const saved=await prisma.guardSite.updateMany({where,data:{lastSync:now,firewall,
    applied:applied===result.revision&&(firewall||!result.blocks.some(b=>b.mode==="both"))?applied:null}});
  if(!saved.count)return jsonError("凭据已撤销",403);
  return Response.json({host,...result},{headers:{"Cache-Control":"no-store"}});
}
