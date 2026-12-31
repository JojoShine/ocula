import { Prisma } from "@prisma/client";
import { z } from "zod";
import { jsonError,parseJsonBody,requireAdminSession, requireReadSession } from "@/lib/api-auth";
import { initialDispatch } from "@/lib/incident-scheduler";
import { baselineLock,trafficCoverage } from "@/lib/baseline-engine";
import { controlSchema,day,step } from "@/lib/baseline-rules";
import prisma from "@/lib/prisma";

const id=z.string().regex(/^[a-f0-9]{64}$/);
const page=z.coerce.number().int().min(1).max(100000).default(1);
const filters=z.object({id:id.optional(),page,summary:z.literal("1").optional(),kind:z.enum(["api","business","actor","ip","process","host","network"]).optional(),
  state:z.enum(["waiting","learning","mature","stable","initial","basic","observe","pending","recent","frozen","blocked","watch","confirmed","recovered"]).optional(),
  agent:z.string().max(128).optional(),q:z.string().trim().max(100).default(""),pending:z.literal("1").optional()});
const send=(data:unknown)=>Response.json(data,{headers:{"Cache-Control":"private, no-store"}});
export async function GET(req:Request){
  const auth=await requireReadSession(req);
  if(!auth.ok)return auth.response;
  const q=filters.safeParse(Object.fromEntries(new URL(req.url).searchParams)).data;
  if(!q)return jsonError("请检查筛选条件");
  const since=new Date(Date.now()-day);
  if(q.summary){
    const [summary]=await prisma.$queryRaw<{objects:number;urgent:number;windows:number;latest:Date|null}[]>`
      SELECT count(DISTINCT "objectId")::int objects,
        count(DISTINCT "objectId") FILTER(WHERE priority>=2)::int urgent,
        count(*)::int windows, max(at) latest
      FROM "BaselineSample" WHERE decision='pending' AND at>=${since}
        ${q.agent?Prisma.sql`AND "objectId" IN (SELECT id FROM "BaselineObject" WHERE "agentId"=${q.agent})`:Prisma.empty}`;
    return send(summary);
  }
  const take=12,skip=(q.page-1)*take;
  if(q.id){
    const obj=await prisma.baselineObject.findUnique({where:{id:q.id}});
    if(!obj)return jsonError("基线已过期",404);
    const where={objectId:q.id,...(q.pending&&{decision:"pending"}),...(q.state==="recent"&&{decision:"pending",at:{gte:since}})};
    const [samples,total,audit,businesses]=await Promise.all([
      prisma.baselineSample.findMany({where,orderBy:{at:"desc"},skip,take}),
      prisma.baselineSample.count({where}),
      prisma.auditLog.findMany({where:{targetType:"baseline",targetId:q.id},orderBy:{createdAt:"desc"},take:12,
        select:{actor:true,action:true,createdAt:true,detailJson:true}}),
      prisma.businessSystem.findMany({orderBy:{name:"asc"},select:{id:true,name:true}})]);
    const control=controlSchema.parse(obj.control);
    const observed=await trafficCoverage(prisma,samples.map(({at,period})=>({
      id:obj.id,agentId:obj.agentId,kind:obj.kind,at,period,control,
    })),true);
    return send({obj,samples:samples.map((s,index)=>({...s,observed:observed.get(index)})),total,audit,businesses});
  }
  const now=Date.now();
  const kindFilter=q.kind?Prisma.sql`AND o.kind=${q.kind}`:Prisma.empty;
  const agentFilter=q.agent?Prisma.sql`AND o."agentId"=${q.agent}`:Prisma.empty;
  const searchFilter=q.q?Prisma.sql`AND strpos(lower(o.label||' '||o.cohort||' '||o.zone),lower(${q.q}))>0`:Prisma.empty;
  const condition=q.state==="recent"?Prisma.sql`WHERE "recentCount">0`:
    q.state==="stable"?Prisma.sql`WHERE state IN ('stable','mature')`:
    q.state==="learning"?Prisma.sql`WHERE state IN ('learning','observe')`:
    q.state?Prisma.sql`WHERE ${["mature","initial","basic","observe","waiting","frozen"].includes(q.state)?Prisma.sql`state`:Prisma.sql`status`}=${q.state}`:Prisma.empty;
  type Listed={id:string;kind:string;agentId:string;control:unknown;lastPending:string|null;pendingPeriod:string|null};
  const [bundle,agents]=await Promise.all([
    prisma.$queryRaw<{counts:unknown[];rows:Listed[]}[]>`
      WITH pending_agg AS (
        SELECT "objectId",count(*)::int pending, max(priority) peak,
          max(priority) FILTER(WHERE at>=${since}) AS "recentPeak",
          count(*) FILTER(WHERE at>=${since})::int AS "recentCount",
          max(at) AT TIME ZONE 'UTC' AS "lastPending",
          (array_agg(period ORDER BY at DESC))[1] AS "pendingPeriod",
          (array_agg(reasons[1] ORDER BY at DESC))[1] AS "pendingReason"
        FROM "BaselineSample" WHERE decision='pending' GROUP BY 1
      ),
      entries AS (
        SELECT o.*,s.decision,coalesce((s.reference#>>'{traffic,values,requests}')::int,0)>0 AS partial,s.reasons,s.blockers,s.priority,s.period,s.reference->>'state' stage,
          (s.reference->>'days')::int days,(s.reference->>'windows')::int windows,
          (s.reference->>'elapsed')::float8 elapsed,(s.reference->>'eligible')::int eligible,
          (s.reference->>'observationOnly')::boolean "observationOnly",s.reference->>'basis' basis,s.reference->>'confidence' confidence,
          coalesce(p.pending,0) pending,coalesce(${q.state==="recent"?Prisma.sql`p."recentPeak"`:Prisma.sql`p.peak`},0) peak,
          coalesce(p."recentCount",0) AS "recentCount",p."lastPending",p."pendingPeriod",p."pendingReason",coalesce(n.name,d.name,'历史节点') AS node,
          CASE WHEN o.control ? 'frozen' THEN 'frozen'
            WHEN (o.control->>'since')::bigint>extract(epoch from o.latest)*1000 THEN 'waiting'
            WHEN o.latest<${new Date(now-86400000)} THEN 'waiting'
            WHEN s.reference->>'state'='waiting' AND s.decision IN ('ready','normal') THEN 'learning'
            ELSE s.reference->>'state' END AS state
        FROM "BaselineObject" o
        JOIN "BaselineSample" s ON s."objectId"=o.id AND s.at=o.latest
        LEFT JOIN pending_agg p ON p."objectId"=o.id
        LEFT JOIN "AgentNode" n ON n.id=o."agentId"
        LEFT JOIN "SshDevice" d ON 'ssh:'||d.id=o."agentId"
        WHERE (s.decision<>'moved' OR coalesce(p.pending,0)>0) ${kindFilter} ${agentFilter} ${searchFilter}
      ),
      summary AS (
        SELECT *,CASE WHEN pending>0 THEN 'pending'
          WHEN state='frozen' THEN 'frozen' WHEN decision IN ('blocked','watch','confirmed') THEN decision
          WHEN decision IN ('ready','normal') AND EXISTS(
            SELECT 1 FROM "BaselineSample" old
            WHERE old."objectId"=entries.id AND old.priority>0 AND old.at<entries.latest
              AND old.decision IN ('confirmed','normal','excluded')
          ) THEN 'recovered' ELSE state END AS status
        FROM entries
      ),
      stats AS (
        SELECT (SELECT count(*)::int FROM "BaselineRecheck" WHERE (${q.agent??""}='' OR "agentId"=${q.agent??""})) rechecking,
          count(*)::int objects,count(*) FILTER(WHERE state IN ('mature','stable','initial','basic'))::int covered,
          count(*) FILTER(WHERE state IN ('stable','mature'))::int stable,count(*) FILTER(WHERE state IN ('learning','observe'))::int learning,
          count(*) FILTER(WHERE "recentCount">0)::int recent,
          count(*) FILTER(WHERE status='pending')::int pending,count(*) FILTER(WHERE status='blocked')::int blocked,
          count(*) FILTER(${q.state?condition:Prisma.sql`WHERE true`})::int total,max(latest) AT TIME ZONE 'UTC' latest
        FROM summary
      ),
      paged AS (
        SELECT * FROM summary ${condition} ORDER BY peak DESC,"lastPending" DESC NULLS LAST,latest DESC,id LIMIT ${take} OFFSET ${skip}
      )
      SELECT coalesce((SELECT json_agg(stats) FROM stats),'[]'::json) AS counts,
        coalesce((SELECT json_agg(to_jsonb(paged) || jsonb_build_object('latest',latest AT TIME ZONE 'UTC')) FROM paged),'[]'::json) AS rows`,
    prisma.$queryRaw`SELECT id,name FROM "AgentNode" WHERE status='active' UNION ALL SELECT 'ssh:'||id,name FROM "SshDevice" WHERE NOT paused ORDER BY name`]);
  const counts=bundle[0]?.counts??[];
  const rows=bundle[0]?.rows??[];
  const pending=rows.flatMap(r=>r.lastPending&&r.pendingPeriod?[{
    id:r.id,kind:r.kind,agentId:r.agentId,control:controlSchema.parse(r.control),at:new Date(r.lastPending),period:r.pendingPeriod,
  }]:[]);
  const coverage=await trafficCoverage(prisma,pending);
  const byId=new Map(pending.map((r,i)=>[r.id,coverage.get(i)]));
  return send({counts,rows:rows.map(r=>({...r,pendingCoverage:byId.get(r.id)})),agents});
}

const action=z.object({
  id,revision:z.number().int().nonnegative(),note:z.string().trim().min(1).max(240),
  action:z.enum(["freeze","resume","rebuild","known","watch","activity","clear","hours","normal","exclude","incident"]),
  at:z.string().datetime().optional(),sampleRevision:z.number().int().nonnegative().optional(),
  businessId:z.string().min(1).max(128).optional(),days:z.number().int().min(1).max(90).optional(),
  start:z.number().int().min(0).max(23).optional(),end:z.number().int().min(0).max(23).optional(),
  name:z.string().trim().min(1).max(40).optional(),
}).strict();

export async function PATCH(req:Request){
  const auth=requireAdminSession(req);
  if(!auth.ok)return auth.response;
  if(req.headers.get("sec-fetch-site")==="cross-site"||!req.headers.get("content-type")?.startsWith("application/json"))return jsonError("请从管理控制台操作",403);
  const body=await parseJsonBody(req);
  if(!body.ok)return body.response;
  const v=action.safeParse(body.data).data;
  if(!v)return jsonError("请检查参数并填写研判依据");
  return prisma.$transaction(async tx=>{
    await tx.$queryRaw`SELECT 1 FROM pg_advisory_xact_lock(${baselineLock}::bigint)`;
    const obj=await tx.baselineObject.findUnique({where:{id:v.id}});
    if(!obj||obj.revision!==v.revision)return jsonError("基线已变化，请刷新",409);
    const control=controlSchema.parse(obj.control),now=new Date();
    let incidentId:string|undefined,previous:string|undefined;
    switch(v.action){
      case "freeze":if(control.frozen)return jsonError("已冻结",409);control.frozen=+now;break;
      case "resume":if(!control.frozen)return jsonError("未冻结",409);delete control.frozen;break;
      case "rebuild":control.since=+now;delete control.frozen;break;
      case "known":case "watch":case "activity":
        if(v.action==="activity"&&(!v.days||!v.name))return jsonError("请填写活动名称和天数");
        if(v.action==="watch"&&!v.days)return jsonError("请选择观察天数");
        control.mode=v.action;control.from=+now;delete control.until;delete control.name;
        if(v.action!=="known"&&v.days)control.until=+now+v.days*day;
        if(v.action==="activity")control.name=v.name;
        break;
      case "clear":delete control.mode;delete control.until;delete control.from;delete control.name;break;
      case "hours":
        if(v.start===undefined||v.end===undefined||v.start===v.end)return jsonError("请设置不同的开始和结束小时");
        control.start=v.start;control.end=v.end;break;
      default:{
        if(!v.at||v.sampleRevision===undefined)return jsonError("请选择一个样本");
        const key={objectId:v.id,at:new Date(v.at)};
        const sample=await tx.baselineSample.findUnique({where:{objectId_at:key}});
        if(!sample||sample.revision!==v.sampleRevision||["confirmed","moved"].includes(sample.decision))return jsonError("样本已变化或已转入事件",409);
        previous=sample.decision;
        if(v.action==="normal"&&(sample.decision==="watch"||sample.decision==="frozen"||sample.blockers.length||control.frozen||+sample.at<(control.since??0)))
          return jsonError("冻结中、重建前或存在采集与风险隔离的窗口不能加入学习",409);
        if(v.action==="incident"){
          if(!v.businessId)return jsonError("请选择负责业务");
          const b=await tx.businessSystem.findUnique({where:{id:v.businessId}});
          if(!b||obj.businessId&&obj.businessId!==b.id)return jsonError("请核实负责业务",409);
          const end=new Date(+sample.at+step);
          const source=await tx.observationRisk.create({data:{key:"baseline:"+obj.id+":"+v.at,agentId:obj.agentId,
            subject:obj.id,kind:"baseline",codes:["baseline"],status:"confirmed",note:v.note,firstAt:sample.at,lastAt:end,
            evidence:{reason:v.note,details:sample.reasons,confidence:"confirmed"}}});
          const dispatch=await initialDispatch(tx,b.id,b.owner,[{kind:"observation"}],now);
          const item=await tx.incident.create({data:{businessId:b.id,businessName:b.name,owner:b.owner,importance:b.importance,
            ...dispatch.fields,openedAt:sample.at,lastSeenAt:end,endedAt:now,signals:{create:{kind:"observation",sourceId:source.id,
              fingerprint:"baseline:"+obj.id,title:"行为基线 · "+obj.label,detail:[...sample.reasons,v.note].join(" · "),
              severity:sample.priority>=2?"high":"medium",endpoints:[],observedAt:end,openedAt:sample.at,lastSeenAt:end,endedAt:now}}}});
          incidentId=item.id;
          await dispatch.notify(item);
        }
        await tx.baselineSample.update({where:{objectId_at:key},data:{decision:incidentId?"confirmed":v.action==="normal"?"normal":"excluded",
          incidentId,revision:{increment:1}}});
      }
    }
    await tx.baselineObject.update({where:{id:v.id},data:{revision:{increment:1},control}});
    await tx.auditLog.create({data:{actor:auth.username,action:"baseline."+v.action,targetType:"baseline",targetId:v.id,
      detailJson:{note:v.note,at:v.at,previous,incidentId,before:obj.control,after:control}}});
    return send({ok:true,incidentId});
  });
}
