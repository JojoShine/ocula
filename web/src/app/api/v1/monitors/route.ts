import { recentChecks } from "@/lib/recent-checks";
import { Prisma } from "@prisma/client";
import { z } from "zod";
import prisma from "@/lib/prisma";
import { jsonError, parseJsonBody, requireAdminSession, writeAuditLog } from "@/lib/api-auth";
import { parsePaginationParams } from "@/lib/pagination";
import { enabledMonitorKinds, monitorInput } from "@/lib/availability";
import { devicePublicKey } from "@/lib/ssh-monitor";
import { allowedHosts, readCredential } from "@/lib/service-check";

export async function GET(req:Request) {
  const auth = requireAdminSession(req);
  if (!auth.ok) return auth.response;
  const params = new URL(req.url).searchParams;
  const {page,pageSize} = parsePaginationParams(params,{defaultPageSize:10,maxPageSize:50});
  const id = params.get("id");
  const hours = Number(params.get("hours") ?? 24);
  if (![1,24,168,720].includes(hours)) return jsonError("时段无效");
  const where = {kind:{in:enabledMonitorKinds},...(id?{id}:{})};
  const total = await prisma.serviceMonitor.count({where});
  if (id && !total) return jsonError("监控目标不存在。",404);
  const current = Math.min(page,Math.max(1,Math.ceil(total/pageSize)));
  const since = new Date(Date.now()-hours*3600000);
  const monitors = await prisma.serviceMonitor.findMany({
    where,orderBy:[{createdAt:"asc"},{id:"asc"}],skip:(current-1)*pageSize,take:pageSize,
    select:{id:true,name:true,host:true,kind:true,port:true,path:true,ifIndex:true,paused:true},
  });
  type Summary = {monitorId:string;total:number;success:number;avgMs:number|null};
  const [checks,stats] = await Promise.all([
    recentChecks(prisma,id?20:1,monitors.map(m=>m.id)),
    monitors.length ? await prisma.$queryRaw<Summary[]>`
    SELECT "monitorId", count(*)::int AS total, count(*) FILTER(WHERE ok)::int AS success,
      round(avg(ms) FILTER(WHERE ok))::int AS "avgMs"
    FROM "ServiceCheck" WHERE "at" >= ${since} AND "monitorId" IN (${Prisma.join(monitors.map(m=>m.id))}) GROUP BY 1` : [],
  ]);
  const rows = monitors.map(m=>({total:0,success:0,avgMs:null,...m,checks:checks.get(m.id)??[],...stats.find(s=>s.monitorId===m.id)}));
  const buckets = id ? await prisma.$queryRaw`
    SELECT floor(extract(epoch FROM ("at"-${since}::timestamp))/${hours*60})::int AS bucket,
      count(*)::int AS total, count(*) FILTER (WHERE ok)::int AS success,
      round(avg(ms) FILTER(WHERE ok))::int AS ms
    FROM "ServiceCheck" WHERE "monitorId"=${id} AND "at">=${since} GROUP BY 1 ORDER BY 1` : [];
  return Response.json({rows,page:current,total,buckets,since,hosts:allowedHosts(),publicKey:devicePublicKey()},
    {headers:{"Cache-Control":"no-store"}});
}

const id = z.string().min(1).max(64);
const input = z.discriminatedUnion("action",[
  z.object({action:z.literal("add"),monitor:monitorInput,sealed:z.string().min(1).max(4096).optional()}).strict(),
  z.object({action:z.literal("remove"),id}).strict(),
  z.object({action:z.literal("pause"),id}).strict(),
  z.object({action:z.literal("resume"),id}).strict(),
]);
export async function POST(req:Request) {
  const auth = requireAdminSession(req);
  if (!auth.ok) return auth.response;
  if (req.headers.get("sec-fetch-site")==="cross-site" || !req.headers.get("content-type")?.startsWith("application/json")) return jsonError("请从管理控制台操作。",403);
  const body = await parseJsonBody(req);
  if (!body.ok) return body.response;
  const parsed = input.safeParse(body.data);
  if (!parsed.success) return jsonError("请检查监控类型、地址、端口和路径，路径不得包含参数。");
  const data = parsed.data;
  let targetId:string;
  if (data.action==="add") {
    const d = data.monitor;
    if (!enabledMonitorKinds.includes(d.kind)) return jsonError("该监控类型已停用。",403);
    if (!allowedHosts().includes(d.host)) return jsonError("目标未获监控授权。",403);
    if (d.kind.startsWith("snmp")) {
      if (!data.sealed) return jsonError("需要 SNMP 只读凭据。");
      try { readCredential(d,data.sealed); } catch { return jsonError("请检查 SNMP 凭据和设备密钥。"); }
    } else if (data.sealed) return jsonError("此类型无需凭据。");
    try {
      const saved = await prisma.serviceMonitor.create({data:{...d,sealed:data.sealed},select:{id:true}});
      targetId = saved.id;
    } catch (e) {
      if (e instanceof Prisma.PrismaClientKnownRequestError && e.code==="P2002") return jsonError("该监控目标已存在。",409);
      throw e;
    }
  } else {
    targetId = data.id;
    const where = {id:targetId,kind:{in:enabledMonitorKinds}};
    const result = data.action==="remove" ? await prisma.serviceMonitor.deleteMany({where})
      : await prisma.serviceMonitor.updateMany({where,data:{paused:data.action==="pause",nextPollAt:new Date()}});
    if (!result.count) return jsonError("监控目标不存在。",404);
  }
  await writeAuditLog({actor:auth.username,action:"monitor."+data.action,targetType:"serviceMonitor",targetId});
  return Response.json({ok:true,id:targetId});
}
