import { recovery } from "@/lib/incident-recovery";
import { trafficSnapshot } from "@/lib/incident-scheduler";
import type { Incident, IncidentSignal, Prisma } from "@prisma/client";
import { z } from "zod";
import { incidentAccess, incidentBody } from "@/lib/incident-access";
import { command, incidentLink, permissions } from "@/lib/incident-workflow";
import { record, team } from "@/lib/incident-notifications";
import { getAdminCredentials } from "@/lib/auth";
import { jsonError } from "@/lib/api-auth";
import { incidentDiagnosis } from "@/lib/incident-diagnosis";
import { summarize } from "@/lib/incidents";
import { parsePaginationParams } from "@/lib/pagination";
import prisma from "@/lib/prisma";

const id = z.string().min(1).max(100);
const filters = z.object({
  id:id.optional(),businessId:id.optional(),
  status:z.enum(["active","ended","all","open","mine","closed","feedback"]).default("active"),
  kind:z.enum(["all","host","service","traffic","risk","observation"]).default("all"),
  q:z.string().trim().max(100).default(""),
});
const options = {headers:{"Cache-Control":"no-store"}};
function summary({signals,...row}:Incident & {signals:IncidentSignal[]}) {
  return {...row,...summarize(signals),count:signals.length,uncertain:signals.some(s=>s.uncertain && !s.endedAt)};
}

export async function GET(req:Request) {
  const user=await incidentAccess(req);
  if (!user) return jsonError("请重新登录",401);
  const scope=user.businessIds;
  const params = new URL(req.url).searchParams;
  const parsed = filters.safeParse(Object.fromEntries(params));
  if (!parsed.success) return jsonError("事件筛选条件无效");
  const {id,businessId,status,kind,q} = parsed.data;
  if (id) {
    const item = await prisma.incident.findUnique({where:{id,businessId:scope?{in:scope}:undefined},include:{
      activities:{orderBy:[{at:"asc"},{id:"asc"}],select:{id:true,action:true,actor:true,body:true,at:true,delivery:true,emails:{select:{delivery:true}}}},
      signals:{orderBy:[{openedAt:"asc"},{id:"asc"}]},
    }});
    if (!item) return jsonError("事件不存在",404);
    const sources = item.signals.filter(s=>s.resource).map(s=>s.sourceId);
    const related = sources.length ? await prisma.incident.findMany({
      where:{businessId:{not:item.businessId,in:scope},signals:{some:{kind:{in:["host","service"]},sourceId:{in:sources}}}},
      select:{id:true,businessName:true},orderBy:{businessName:"asc"},
    }) : [];
    const allowed=permissions(user,item);
    const members=allowed.includes("assign") ? [{username:getAdminCredentials().username,role:"admin"},...await team(prisma,item.businessId)] : [];
    const wecom=user.role==="admin" && (process.env.OCULA_INCIDENT_CHANNEL??"wecom")==="wecom"
      ? {configured:!!process.env.OCULA_INCIDENT_WEBHOOK,link:!!incidentLink(process.env.OCULA_CONSOLE_URL,item.id)} : undefined;
    return Response.json({...summary(item),wecom,signals:item.signals,related,allowed,members,diagnosis:await incidentDiagnosis(item,scope)},options);
  }
  const where:Prisma.IncidentWhereInput = {
    businessId:{equals:businessId,in:scope},
    endedAt:status==="active"?null:status==="ended"?{not:null}:undefined,
    stage:status==="mine" || status==="open"?{not:"closed"}:status==="closed"?"closed":undefined,
    assignee:status==="mine"?user.username:undefined,
    falsePositive:status==="feedback"?true:undefined,
    signals:kind==="all"?undefined:{some:{kind}},
    ...(q && {businessName:{contains:q,mode:"insensitive"}}),
  };
  const {page,pageSize} = parsePaginationParams(params,{defaultPageSize:10,maxPageSize:50});
  const total = await prisma.incident.count({where});
  const current = Math.min(page,Math.max(1,Math.ceil(total/pageSize)));
  const items = await prisma.incident.findMany({
    where,orderBy:[{lastSeenAt:"desc"},{id:"asc"}],skip:(current-1)*pageSize,take:pageSize,
    include:{signals:true},
  });
  return Response.json({rows:items.map(summary),page:current,total},options);
}

export async function POST(req:Request) {
  const user=await incidentAccess(req);
  if (!user) return jsonError("请重新登录",401);
  const body=await incidentBody(req);
  if (!body.ok) return body.response;
  const parsed=command.safeParse(body.data);
  if (!parsed.success) return jsonError("请填写完整的处置或复盘信息，误报须注明规则调整建议");
  const cmd=parsed.data;
  return prisma.$transaction(async tx=>{
    const item=await tx.incident.findUnique({where:{id:cmd.id,businessId:user.businessIds?{in:user.businessIds}:undefined}});
    if (!item) return jsonError("事件不存在",404);
    const conflict=()=>jsonError("事件已更新，请刷新后重试",409);
    if (cmd.revision!==item.revision) return conflict();
    if (!permissions(user,item).includes(cmd.action)) return jsonError("当前角色或事件状态不允许该操作",403);
    const now=new Date();
    let update:Prisma.IncidentUpdateManyMutationInput={};
    let message="";
    let extra:string[]=[];
    switch (cmd.action) {
      case "assign": {
        if (cmd.assignee===item.assignee || (cmd.assignee!==getAdminCredentials().username &&
          !(await team(tx,item.businessId)).some(m=>m.username===cmd.assignee))) return jsonError("请选择其他有权限的处理人");
        update={stage:"pending",assignee:cmd.assignee,dueAt:new Date(+now+15*60000),escalatedAt:null,
          watchAt:null,verifiedAt:null,recovery:null};
        message="分派给 "+cmd.assignee;
        extra=[cmd.assignee];
        break;
      }
      case "resume":
      case "claim":
        update={stage:"working",assignee:user.username,dueAt:new Date(+now+60*60000),escalatedAt:null,
          watchAt:null,verifiedAt:null,recovery:null};
        message=cmd.action==="resume"?cmd.body:"已确认接手";
        break;
      case "note":
        message=cmd.body;
        extra=(await team(tx,item.businessId)).map(m=>m.username);
        break;
      case "watch":
        update={stage:"watching",watchAt:now,dueAt:null,escalatedAt:null};
        message=cmd.body;
        break;
      case "close": {
        const signals=await tx.incidentSignal.findMany({where:{incidentId:item.id}});
        const traffic=new Map<string,{known:number;failures:number}[]>();
        if (signals.some(s=>s.kind==="traffic")) {
          const {rows}=await trafficSnapshot(tx,now);
          for (const r of rows) traffic.set(r.system.id,r.windows);
        }
        const check=await recovery(tx,{...item,signals},now,traffic);
        if (!check.ok) return jsonError(check.message,409);
        update={stage:"closed",closedAt:now,verifiedAt:now,recovery:check.message,falsePositive:cmd.falsePositive,
          ruleFeedback:cmd.falsePositive?cmd.ruleFeedback:null};
        message=["原因 · "+cmd.cause,"处置 · "+cmd.resolution,"后续改进 · "+cmd.followUp,
          ...(cmd.falsePositive?["误报规则建议 · "+cmd.ruleFeedback]:[])].join("\n");
        break;
      }
    }
    const result=await tx.incident.updateMany({where:{id:item.id,revision:cmd.revision},data:{...update,revision:{increment:1}}});
    if (!result.count) return conflict();
    await record(tx,item,cmd.action,message,now,user.username,extra);
    return Response.json({ok:true});
  });
}
