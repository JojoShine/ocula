import { egressScope } from "@/lib/egress-scope";
import {observationKey} from "@/lib/review-signals";
import {reviewActions} from "@/lib/review";
import type {Decision} from "@/lib/review-queue";
import { queueVisits,queueReview } from "@/lib/baseline-recheck";
import { insights } from "@/lib/traffic-insights";
import { z } from "zod";
import { Prisma } from "@prisma/client";
import { jsonError,parseJsonBody,requireAdminSession, requireReadSession } from "@/lib/api-auth";
import { activeMarks,markExpression,peerInfo } from "@/lib/traffic-marks";
import { profiles } from "@/lib/observation-analysis";
import { categories } from "@/lib/traffic-class";
import prisma from "@/lib/prisma";

const id=z.string().min(1).max(128);
const options={headers:{"Cache-Control":"private, no-store"}};
const filters=z.object({
  view:z.enum(["traffic","egress","reading","profiles","peers","allows","links","quality","suggest"]),
  agent:z.string().max(128).default(""),category:z.enum(categories).optional(),
  q:z.string().trim().max(96).default(""),page:z.coerce.number().int().min(1).max(100000).default(1),
  status:z.enum(["open","confirmed","dismissed","allowed","observed"]).optional(),
});
export async function GET(req:Request){
  const auth=await requireReadSession(req);
  if(!auth.ok)return auth.response;
  const parsed=filters.safeParse(Object.fromEntries(new URL(req.url).searchParams));
  if(!parsed.success)return jsonError("无效筛选条件",400);
  const {agent,category,q,page,view,status}=parsed.data;
  const agents=await prisma.agentNode.findMany({where:{status:"active"},select:{id:true,name:true},orderBy:{name:"asc"}});
  if(agent && !agents.some(a=>a.id===agent))return jsonError("节点不可用",409);
  const now=Date.now(),take=12,skip=(page-1)*take;
  const agentId=agent||{in:agents.map(a=>a.id)};
  const send=(rows:unknown[],total:number,summary:unknown[]=[])=>Response.json({agents,rows,total,summary},options);
  if(view==="links"||view==="quality"||view==="suggest"){
    const businesses=view==="links"?await prisma.businessSystem.findMany({select:{id:true,name:true}}):undefined;
    return Response.json({agents,businesses,summary:[],...await insights(prisma,agent,page,q,view,new Set(agents.map(a=>a.id)))},options);
  }
  if(view==="traffic"){
    const rules=await activeMarks(prisma,agent);
    const spec=new Map(rules.map(r=>[r.id,r.spec]));
    const categoriesById=JSON.stringify(Object.fromEntries(rules.map(r=>[r.id,r.spec.category])));
    const expr=markExpression(rules);
    const from=Prisma.sql`FROM "ApiVisit" v JOIN "ApiEndpoint" e ON e.id=v."endpointId"
      JOIN "Asset" a ON a.id=e."assetId" JOIN "AgentNode" n ON n.id=v."agentId"
      WHERE n.status='active' AND NOT a."inventoryExcluded" AND v."occurredAt">${new Date(now-86400000)}
        AND v."occurredAt"<=${new Date(now)}
        ${agent?Prisma.sql`AND v."agentId"=${agent}`:Prisma.empty}
        ${q?Prisma.sql`AND strpos(lower(a.host||e."normalizedPath"||' '||coalesce(v.ip,'')),lower(${q}))>0`:Prisma.empty}`;
    const data=Prisma.sql`WITH raw AS (SELECT v."agentId",v."endpointId",v."clientType",v."trafficClass",v."classReason",v."classConfidence",
        v.ip,v."sourceBasis",a.host,e.method,e."normalizedPath",e."observedPort",v."occurredAt",${expr} AS rule ${from}),
      classified AS (SELECT *,coalesce(${categoriesById}::jsonb->>rule,"trafficClass") AS effective FROM raw)`;
    type Line={total:number;rule:string;normalizedPath:string;effective:string;clientType:string;ip:string|null};
    const rows=await prisma.$queryRaw<Line[]>`${data}, g AS (
        SELECT "agentId","endpointId","clientType",effective,"classReason","classConfidence",ip,"sourceBasis",host,method,
          "normalizedPath","observedPort",rule,count(*)::int AS requests,max("occurredAt") AS latest
        FROM classified ${category?Prisma.sql`WHERE effective=${category}`:Prisma.empty}
        GROUP BY 1,2,3,4,5,6,7,8,9,10,11,12,13)
      SELECT g.*,o.category AS manual,o.note,count(*) OVER()::int AS total FROM g
      LEFT JOIN "TrafficOverride" o USING("agentId","endpointId","clientType")
      ORDER BY latest DESC,requests DESC,g."endpointId",g."agentId",g."clientType",g.ip,g.rule LIMIT ${take} OFFSET ${skip}`;
    const summary=await prisma.$queryRaw<unknown[]>`${data} SELECT effective AS category,count(*)::int AS requests,
      count(*) FILTER(WHERE "classReason"='')::int AS legacy,
      count(*) FILTER(WHERE "classReason"<>'' AND (c.rule IS NOT NULL OR o.category IS NOT NULL))::int AS manual
      FROM classified c LEFT JOIN "TrafficOverride" o USING("agentId","endpointId","clientType") GROUP BY 1`;
    return send(rows.map(r=>({...r,mark:spec.get(r.rule),trafficClass:r.effective})),rows[0]?.total??0,summary);
  }
  if(view==="profiles"){
    const rows=(await profiles(prisma,now,agent)).filter(r=>agents.some(a=>a.id===r.agentId) &&
      [r.actor,...r.businesses,...r.apis].join(" ").toLowerCase().includes(q.toLowerCase()));
    return send(rows.slice(skip,skip+take),rows.length);
  }
  if(view==="peers"){
    const where:Prisma.EgressSampleWhereInput={...(await egressScope(prisma)).samples,agentId,at:{gt:new Date(now-7*86400000)},OR:["subject","process","domain"].map(k=>({[k]:{contains:q,mode:"insensitive"}}))};
    const [pageRows,total]=await Promise.all([prisma.egressSample.findMany({where,orderBy:[{at:"desc"},{subject:"asc"}],skip,take}),prisma.egressSample.count({where})]);
    const rules=await activeMarks(prisma,agent);
    return send(pageRows.map(r=>({...r,...peerInfo(rules,r),tx:Number(r.tx),rx:Number(r.rx)})),total);
  }
  if(view==="allows"){
    const where={agentId,until:{gt:new Date(now)},subject:{contains:q}};
    return send(await prisma.egressAllow.findMany({where,orderBy:{until:"desc"},skip,take}),await prisma.egressAllow.count({where}));
  }
  const where:Prisma.ObservationRiskWhereInput={...(view==="egress"?(await egressScope(prisma)).risks:{}),agentId,kind:view,status,lastAt:{gt:new Date(now-(view==="reading"?30:7)*86400000)},
    OR:[{subject:{contains:q,mode:"insensitive"}},{id:{equals:q}},{codes:{has:q}}]};
  const [rows,total]=await Promise.all([prisma.observationRisk.findMany({where,orderBy:[{lastAt:"desc"},{id:"asc"}],skip,take}),
    prisma.observationRisk.count({where})]);
  const incidents=await prisma.incidentSignal.findMany({where:{kind:"observation",sourceId:{in:rows.map(r=>r.id)}},select:{sourceId:true,incidentId:true}});
  const decisions=await prisma.auditLog.findMany({where:{targetType:"security_review",targetId:{in:rows.map(observationKey)}},
    orderBy:{createdAt:"desc"},distinct:["targetId"],select:{detailJson:true,targetId:true}});
  return send(rows.map(r=>{
    const d=decisions.find(x=>x.targetId===observationKey(r))?.detailJson as unknown as Decision|undefined;
    const current=d&&(!d.expires||d.expires>now)&&(!["close","incident"].includes(d.action)||+r.lastAt<=d.last)&&d.action!=="reopen"?d:undefined;
    return {...r,groupDecision:current&&reviewActions[current.action],incidentId:current?.incident??incidents.find(x=>x.sourceId===r.id)?.incidentId};
  }),total);
}

const note=z.string().trim().min(1).max(240);
const action=z.discriminatedUnion("action",[
  z.object({action:z.literal("correct"),agentId:id,endpointId:id,clientType:id,category:z.enum(categories).nullable(),note}).strict(),
  z.object({action:z.literal("review"),id,status:z.enum(["confirmed","dismissed","allowed"]),note,days:z.union([z.literal(7),z.literal(30)]).optional()}).strict(),
  z.object({action:z.literal("revoke"),agentId:id,subject:id,note}).strict(),
]);
export async function PATCH(req:Request){
  const auth=requireAdminSession(req);
  if(!auth.ok)return auth.response;
  if(req.headers.get("sec-fetch-site")==="cross-site" || !req.headers.get("content-type")?.startsWith("application/json"))return jsonError("请从管理控制台操作",403);
  const body=await parseJsonBody(req);
  if(!body.ok)return body.response;
  const d=action.safeParse(body.data).data;
  if(!d)return jsonError("请核实处置范围并填写原因",400);
  const ok=await prisma.$transaction(async db=>{
    if(d.action==="correct"){
      const {agentId,endpointId,clientType,category,note}=d;
      const scope={agentId,endpointId,clientType};
      if(!await db.apiVisit.findFirst({where:{...scope,classReason:{not:""}},select:{id:true}}))return false;
      if(category)await db.trafficOverride.upsert({where:{agentId_endpointId_clientType:scope},create:{...scope,category,note},update:{category,note}});
      else await db.trafficOverride.deleteMany({where:scope});
      await db.$executeRaw`UPDATE "ApiVisit" SET "trafficClass"=coalesce(${category}::text,CASE WHEN "classReason"='' THEN "trafficClass" ELSE predicted END),learnable=false
        WHERE "agentId"=${agentId} AND "endpointId"=${endpointId} AND "clientType"=${clientType}
          AND "classReason"<>'' AND "occurredAt">${new Date(Date.now()-86400000)}`;
      await queueVisits(db,agentId,Prisma.sql`v."endpointId"=${endpointId} AND v."clientType"=${clientType}`);
    }else if(d.action==="review"){
      const r=await db.observationRisk.findUnique({where:{id:d.id}});
      if(!r || !["open","observed"].includes(r.status) || (d.status==="allowed" && (r.kind!=="egress" || !d.days)))return false;
      if(!(await db.observationRisk.updateMany({where:{id:r.id,status:r.status},data:{status:d.status,note:d.note}})).count)return false;
      await queueReview(db,r);
      if(d.status==="allowed" && d.days){
        const key={agentId:r.agentId,subject:r.subject};
        const values={reason:d.note,until:new Date(Date.now()+d.days*86400000)};
        await db.egressAllow.upsert({where:{agentId_subject:key},create:{...key,...values},update:values});
      }
    }else if(!(await db.egressAllow.deleteMany({where:{agentId:d.agentId,subject:d.subject}})).count)return false;
    await db.auditLog.create({data:{actor:auth.username,action:"observations."+d.action,targetType:"observation",targetId:d.action==="review"?d.id:d.agentId,detailJson:d}});
    return true;
  });
  return ok?Response.json({ok},options):jsonError("记录已变化或处置范围无效，请刷新",409);
}
