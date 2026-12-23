import { externalName } from "@/lib/external-guidance";
import { recovery } from "@/lib/incident-recovery";
import { trafficSnapshot } from "@/lib/incident-scheduler";
import type { Incident, IncidentSignal, Prisma } from "@prisma/client";
import { z } from "zod";
import { incidentAccess, incidentBody } from "@/lib/incident-access";
import { resolveSelected, DecisionConflict } from "@/lib/incident-decisions";
import { command, incidentLink, permissions, resolvedStatuses } from "@/lib/incident-workflow";
import { record, team } from "@/lib/incident-notifications";
import { getAdminCredentials } from "@/lib/auth";
import { jsonError } from "@/lib/api-auth";
import { incidentDiagnosis } from "@/lib/incident-diagnosis";
import { assignEndpoint,businessRule } from "@/lib/business";
import { RISK_EVIDENCE_WHERE } from "@/lib/fact-eligibility";
import { type ReviewedSignal,type RiskReview,summarize } from "@/lib/incidents";
import { parsePaginationParams } from "@/lib/pagination";
import prisma from "@/lib/prisma";

const id = z.string().min(1).max(100);
const filters = z.object({
  id:id.optional(),businessId:id.optional(),
  status:z.enum(["active","ended","all","open","mine","closed","feedback"]).default("active"),
  kind:z.enum(["all","host","service","traffic","risk","external","gateway","observation"]).default("all"),
  q:z.string().trim().max(100).default(""),
});
const options = {headers:{"Cache-Control":"no-store"}};
// Resolve the current verdict at read time. Never overwrite the signal captured when the incident opened.
async function reviewed(items:(Incident & {signals:IncidentSignal[]})[],scope:string[]|undefined,detail=false) {
  const ids=[...new Set(items.flatMap(i=>i.signals.filter(s=>s.kind==="risk").map(s=>s.sourceId)))];
  const facts=ids.length?await prisma.riskFact.findMany({where:{id:{in:ids},supersededByFactId:null,
    asset:{inventoryExcluded:false},OR:[{excludedAt:null},{status:"false_positive"}]},
    select:{id:true,title:true,status:true,severity:true,occurrenceCount:true,reopenCount:true,source:true,rule:{select:{code:true,name:true}},
      asset:{select:{host:true}},endpoint:{select:{businessId:true,normalizedPath:true,observedPort:true}},
      evidences:detail&&!scope?{where:RISK_EVIDENCE_WHERE,select:{id:true},take:1}:false}}):[];
  const systems=scope&&facts.length?(await prisma.businessSystem.findMany({select:{id:true,rules:true}}))
    .map(s=>({...s,rules:businessRule.array().parse(s.rules)})):[];
  const byId=new Map(facts.filter(f=>{
    if(!scope)return true;
    const {id}=assignEndpoint({...f.endpoint,host:f.asset.host},systems);
    return id&&scope.includes(id);
  }).map(f=>[f.id,f]));
  const audits=detail&&!scope&&ids.length?await prisma.auditLog.findMany({
    where:{action:"fact.review.v1",targetType:"risk_fact",targetId:{in:ids}},
    select:{targetId:true,createdAt:true,detailJson:true},orderBy:{createdAt:"desc"},distinct:["targetId"],
  }):[];
  const latest=new Map(audits.map(a=>[a.targetId,a]));
  return items.map(item=>({...item,signals:item.signals.map((s):ReviewedSignal=>{
    const f=s.kind==="risk" && byId.get(s.sourceId);
    if(!f || f.reopenCount!==(s.reopenCount??0))return s;
    const info=f.source==="external"&&externalName(f.rule.name);
    const title=info&&f.title.startsWith(f.rule.name)?info.title+" · "+f.title:f.title;
    const review:RiskReview={title,severity:f.severity,status:f.status,code:f.rule.code,
      ...(!scope&&detail&&{occurrenceCount:f.occurrenceCount}),canOpen:detail&&!scope&&f.status!=="false_positive"&&!!f.evidences?.length};
    const audit=latest.get(f.id);
    if(audit&&audit.createdAt>=s.openedAt) {
      const parsed=z.object({reason:z.string().max(1000),after:z.object({
        title:z.literal(f.title),severity:z.literal(f.severity),status:z.literal(f.status),
      })}).safeParse(audit.detailJson);
      if(parsed.success){review.reason=parsed.data.reason;review.reviewedAt=audit.createdAt.toISOString();}
    }
    return {...s,review};
  })}));
}

function summary({signals,...row}:Incident & {signals:ReviewedSignal[]}) {
  const closureHint=!!row.endedAt && row.stage!=="closed" && signals.some(s=>
    s.review?.status==="observing"||s.review?.status==="false_positive") &&
    signals.every(s=>s.endedAt && s.review && ["observing","false_positive","fixed","accepted","mitigated"].includes(s.review.status));
  const current=signals.map(s=>s.review?{...s,severity:s.review.severity}:s);
  const risks=signals.filter(s=>s.kind==="risk");
  const riskProgress={total:risks.length,resolved:risks.filter(s=>s.review&&resolvedStatuses.includes(s.review.status)).length,
    observing:risks.filter(s=>s.review?.status==="observing").length,unknown:risks.filter(s=>!s.review).length};
  return {...row,riskProgress,...summarize(current),closureHint,count:signals.length,activeCount:signals.filter(s=>!s.endedAt).length,uncertain:signals.some(s=>s.uncertain && !s.endedAt)};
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
    const [current]=await reviewed([item],scope,true);
    return Response.json({...summary(current),wecom,signals:current.signals,related,allowed,members,diagnosis:await incidentDiagnosis(current,scope)},options);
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
  return Response.json({rows:(await reviewed(items,scope)).map(summary),page:current,total},options);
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
    if(cmd.action==="manualClose"&&cmd.decisions){
      if(user.role!=="admin"||user.businessIds)return jsonError("仅限管理员同步处置风险",403);
      const [lock]=await tx.$queryRaw<{acquired:boolean}[]>`SELECT pg_try_advisory_xact_lock(1868786796, 2) AS acquired`;
      if(!lock.acquired)return jsonError("事件同步中，请稍后重试",409);
    }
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
      case "manualClose": {
        update={stage:"closed",closedAt:now,dueAt:null,escalatedAt:null,verifiedAt:null,
          recovery:"手动结案，结案时未验证业务恢复"};
        message=(item.endedAt?"结案时信号已结束":"结案时仍有未结束信号，继续监测")+"。结案原因 · "+cmd.body;
        if(cmd.decisions){
          const {active,summary}=await resolveSelected(tx,item.id,cmd.decisions,user.username,cmd.body,now);
          if(!active)update.endedAt=now;
          const allFalse=!active && cmd.decisions.every(d=>d.resolution==="false_positive") &&
            await tx.incidentSignal.count({where:{incidentId:item.id}})===cmd.decisions.length;
          update.falsePositive=allFalse;
          message="同步处置 · "+summary+" · 仍活跃 "+active+" 项。结案原因 · "+cmd.body;
        }
        break;
      }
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
    if (!result.count) throw new DecisionConflict();
    const activity=await record(tx,item,cmd.action,message,now,user.username,extra);
    if (cmd.action==="manualClose") {
      await tx.auditLog.create({data:{actor:user.username,action:"incidents.manualClose",targetType:"incident",targetId:item.id,
        detailJson:{stage:item.stage,signalsEnded:!!item.endedAt,revision:item.revision,activityId:activity.id}}});
    }
    return Response.json({ok:true});
  },{timeout:15000}).catch((error:unknown)=>{
    if(error instanceof DecisionConflict)return jsonError("事件或关联风险已更新，请刷新核对后重试",409);
    throw error;
  });
}
