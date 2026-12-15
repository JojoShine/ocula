import type { Prisma } from "@prisma/client";
import { z } from "zod";
import { jsonError, parseJsonBody, requireAdminSession, writeAuditLog } from "@/lib/api-auth";
import { ACTIONABLE_FACT_WHERE, ELIGIBLE_FACT_WHERE } from "@/lib/fact-eligibility";
import { defaults, labels } from "@/lib/host-history";
import { parsePaginationParams } from "@/lib/pagination";
import prisma from "@/lib/prisma";

const monitored: Prisma.HostAlertWhereInput = {
  OR:[{agent:{status:"active"}},{ssh:{paused:false}},{ssh:{lastError:{not:null}}}],
};
const liveService = {monitor:{paused:false}};
const active = {OR:[monitored,liveService],resolvedAt:null};
const filter = z.enum(["active","pending","confirmed","resolved"]);
const source = z.enum(["all","host","api","service"]);

export async function GET(req:Request) {
  const auth = requireAdminSession(req);
  if (!auth.ok) return auth.response;
  const params = new URL(req.url).searchParams;
  const status = filter.safeParse(params.get("status") ?? "active");
  const kind = source.safeParse(params.get("source") ?? "all");
  if (!status.success || !kind.success) return jsonError("告警筛选条件无效");
  const [hostCount,serviceCount,apiCount] = await Promise.all([
    prisma.hostAlert.count({where:{...monitored,resolvedAt:null}}),
    prisma.hostAlert.count({where:{...liveService,resolvedAt:null}}),prisma.riskFact.count({where:ACTIONABLE_FACT_WHERE}),
  ]);
  if (params.get("summary")==="1") return Response.json({hostCount,serviceCount,apiCount});
  const {page,pageSize} = parsePaginationParams(params,{defaultPageSize:10,maxPageSize:50});
  const resolved = status.data==="resolved";
  const ack = status.data==="confirmed";
  const hosts: Prisma.HostAlertWhereInput = resolved ? {resolvedAt:{not:null}} :
    {...active,...(status.data==="active"?{}:{ackAt:ack?{not:null}:null})};
  if (kind.data==="host") hosts.monitorId=null;
  if (kind.data==="service") hosts.monitorId={not:null};
  const facts: Prisma.RiskFactWhereInput = status.data==="active" ? ACTIONABLE_FACT_WHERE :
    {...ELIGIBLE_FACT_WHERE,status:{in:resolved?["fixed","mitigated"]:ack?["confirmed"]:["open","reopened"]}};
  const [hostTotal,apiTotal,limits] = await Promise.all([
    kind.data==="api" ? 0 : prisma.hostAlert.count({where:hosts}),
    kind.data==="host" || kind.data==="service" ? 0 : status.data==="active" ? apiCount : prisma.riskFact.count({where:facts}),
    prisma.hostThreshold.findUnique({where:{id:1}}),
  ]);
  const total = hostTotal+apiTotal;
  const current = Math.min(page,Math.max(1,Math.ceil(total/pageSize)));
  const skip = (current-1)*pageSize;
  const both = !!hostTotal && !!apiTotal;
  const window = {skip:both?0:skip,take:both?skip+pageSize:pageSize};
  const [incidents,risks] = await Promise.all([
    hostTotal ? prisma.hostAlert.findMany({
      where:hosts,...window,orderBy:[{lastSeenAt:"desc"},{id:"asc"}],
      include:{monitor:{select:{kind:true,name:true}},agent:{select:{name:true}},ssh:{select:{name:true}}},
    }) : [],
    apiTotal ? prisma.riskFact.findMany({
      where:facts,...window,orderBy:[{lastSeenAt:"desc"},{id:"asc"}],
      select:{id:true,title:true,severity:true,status:true,lastSeenAt:true,asset:{select:{host:true}}},
    }) : [],
  ]);
  const rows = [
    ...incidents.map(a=>({
      id:a.id,monitorId:a.monitorId,deviceId:a.monitorId?undefined:a.agentId?"agent-"+a.agentId:"ssh-"+a.sshId,
      name:a.monitor ? a.monitor.name+" · "+a.monitor.kind.toUpperCase() : (a.agent?.name ?? a.ssh?.name)+" · "+(a.agentId?"探针":"SSH"),
      title:a.monitor ? (a.monitor.kind.startsWith("snmp")?"SNMP 采集或接口异常":"服务不可用")+" · 连续 3 次检查失败" : a.metric==="stale" ? "主机采集中断 · 超过 "+a.threshold+" 秒未更新" :
        labels[a.metric as keyof typeof labels]+"使用率过高 · "+a.value?.toFixed(1)+"% ≥ "+a.threshold+"%",
      severity:a.monitor || a.metric==="stale"||a.metric==="disk"?"high":"medium",
      status:a.resolvedAt?"resolved":a.ackAt?"confirmed":"pending",
      lastSeenAt:a.lastSeenAt,openedAt:a.openedAt,resolvedAt:a.resolvedAt,ackBy:a.ackBy,ackAt:a.ackAt,
    })),
    ...risks.map(r=>({id:r.id,name:r.asset.host,title:r.title,severity:r.severity,lastSeenAt:r.lastSeenAt,
      status:resolved?"resolved":r.status==="confirmed"?"confirmed":"pending"})),
  ].sort((a,b)=>+b.lastSeenAt - +a.lastSeenAt);
  return Response.json({rows:both?rows.slice(skip,skip+pageSize):rows,page:current,total,hostCount,serviceCount,apiCount,limits:limits??defaults});
}

const pct = z.number().int().min(1).max(100);
const input = z.discriminatedUnion("action",[
  z.object({action:z.literal("ack"),id:z.string().min(1).max(64)}).strict(),
  z.object({action:z.literal("limits"),cpu:pct,memory:pct,disk:pct}).strict(),
]);

export async function POST(req:Request) {
  const auth = requireAdminSession(req);
  if (!auth.ok) return auth.response;
  if (req.headers.get("sec-fetch-site")==="cross-site" || !req.headers.get("content-type")?.startsWith("application/json")) {
    return jsonError("请从管理控制台操作。",403);
  }
  const body = await parseJsonBody(req);
  if (!body.ok) return body.response;
  const result = input.safeParse(body.data);
  if (!result.success) return jsonError("操作无效，阈值应为 1 至 100 的整数。");
  const data = result.data;
  if (data.action==="ack") {
    const changed = await prisma.hostAlert.updateMany({where:{...active,id:data.id,ackAt:null},
      data:{ackAt:new Date(),ackBy:auth.username}});
    if (!changed.count) return jsonError("告警已处理或已失效，请刷新。",409);
    await writeAuditLog({actor:auth.username,action:"alert.ack",targetType:"hostAlert",targetId:data.id});
  } else {
    const {cpu,memory,disk} = data;
    const limits = {cpu,memory,disk};
    await prisma.hostThreshold.upsert({where:{id:1},create:limits,update:limits});
    await writeAuditLog({actor:auth.username,action:"alert.limits",targetType:"hostThreshold",targetId:"1",detailJson:limits});
  }
  return Response.json({ok:true});
}
