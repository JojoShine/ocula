import {enabled} from "@/lib/review-signals";
import {reviewQueue} from "@/lib/review-queue";
import {intrusion} from "@/lib/review";
import {isGateway} from "@/lib/alert-providers";
import {attackOrigin} from "@/lib/attack-origin";
import { pendingGroups } from "@/lib/external-triage";
import { apiTotals } from "@/lib/api-routing";
import { requireReadSession } from "@/lib/api-auth";
import { unlinkedAlerts } from "@/lib/alert-scope";
import { ACTIONABLE_FACT_WHERE } from "@/lib/fact-eligibility";
import prisma from "@/lib/prisma";
import {categoryCounts, factPortGroups, hiddenPortIds} from "@/lib/fact-groups";

type Task = {
  id:string; businessName:string; importance:string; stage:string; assignee:string|null;
  openedAt:Date; endedAt:Date|null; title:string; severity:string; uncertain:boolean; total:number;
};

async function outsideIncidents() {
  const {hosts,facts,external}=await unlinkedAlerts();
  const [resources,risks]=await Promise.all([
    prisma.hostAlert.count({where:{...hosts,...(enabled()&&{metric:{notIn:intrusion}})}}),prisma.riskFact.count({where:facts}),
  ]);
  return {count:resources+(enabled()?0:risks),external};
}

export async function GET(req:Request) {
  const auth=await requireReadSession(req);
  if (!auth.ok) return auth.response;
  const now=new Date();
  const range={gte:new Date(+now-86400000),lte:now};
  // Rank across all open cases before limiting. Ended signals cannot outrank live ones.
  const [tasks,unlinked,newApis,hours,facts,external,categories]=await Promise.all([
    prisma.$queryRaw<Task[]>`
      SELECT i.id, i."businessName", i.importance, i.stage, i.assignee, i."openedAt", i."endedAt",
             s.title, s.severity, s.uncertain, count(*) OVER ()::int AS total
      FROM "Incident" i
      JOIN LATERAL (
        SELECT CASE f.status WHEN 'false_positive' THEN '已判误报 · ' WHEN 'observing' THEN '观察中 · ' ELSE '' END
                 || coalesce(f.title,sig.title) AS title, coalesce(f.severity,sig.severity) AS severity, sig.uncertain,
          CASE coalesce(f.severity,sig.severity) WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 ELSE 1 END AS weight
        FROM "IncidentSignal" sig LEFT JOIN "RiskFact" f ON sig.kind='risk' AND f.id=sig."sourceId"
          AND f."reopenCount"=coalesce(sig."reopenCount",0) AND f."supersededByFactId" IS NULL
          AND (f."excludedAt" IS NULL OR f.status='false_positive')
          AND EXISTS (SELECT 1 FROM "Asset" a WHERE a.id=f."assetId" AND NOT a."inventoryExcluded")
        WHERE sig."incidentId" = i.id
        ORDER BY (sig."endedAt" IS NULL) DESC, weight DESC, sig."lastSeenAt" DESC, sig.id LIMIT 1
      ) s ON true
      WHERE i.stage <> 'closed'
      ORDER BY (i."endedAt" IS NULL) DESC, s.weight DESC,
        CASE i.importance WHEN '核心' THEN 0 WHEN '重要' THEN 1 ELSE 2 END,
        i."dueAt" ASC NULLS LAST, i."lastSeenAt" DESC, i.id LIMIT 5`,
    outsideIncidents(),
    apiTotals(prisma,range.gte).then(counts=>counts.total),
    prisma.$queryRaw<{slot:number;attempts:number;blocked:number;impacts:number}[]>`
      SELECT LEAST(23, floor(extract(epoch FROM (o."occurredAt" - ${range.gte}::timestamp))/3600)::int) AS slot,
        count(*) FILTER (WHERE o.outcome='attempt')::int AS attempts,
        count(*) FILTER (WHERE o.outcome='blocked')::int AS blocked,
        count(*) FILTER (WHERE o.outcome='impact')::int AS impacts
      FROM "AttackObservation" o JOIN "Asset" a ON a.id=o."assetId"
      WHERE NOT a."inventoryExcluded" ${attackOrigin()} AND o."occurredAt" BETWEEN ${range.gte} AND ${now}
      GROUP BY 1`,
    prisma.riskFact.groupBy({by:["status","severity"],where:ACTIONABLE_FACT_WHERE,_count:true}),
    pendingGroups(prisma),
    factPortGroups(prisma).then(groups=>categoryCounts(prisma,{status:"active"},hiddenPortIds(groups))),
  ]);
  const attackHours=Array.from({length:24},(_,slot)=>({at:+range.gte+slot*3600000,attempts:0,blocked:0,impacts:0}));
  for(const {slot,...counts} of hours) Object.assign(attackHours[slot],counts);
  const blocked=hours.reduce((n,h)=>n+h.blocked,0);
  const impacts=hours.reduce((n,h)=>n+h.impacts,0);
  const confirmed=categories.confirmed;
  const risks=external.length+facts.reduce((n,f)=>n+f._count,0);
  const urgent=external.filter(g=>g.rank>=2).length+facts.reduce((n,f)=>["critical","high"].includes(f.severity)?n+f._count:n,0);
  const outsideExternal=external.filter(g=>(!enabled()||isGateway(g))&&!unlinked.external.has(g.key)).length;
  const queue=enabled()?(await reviewQueue(false)).rows:undefined;
  const reviewCount=queue?.filter(r=>r.state==="pending").length;
  const pendingTotal=(tasks[0]?.total??0)+unlinked.count+outsideExternal+(reviewCount??0);
  return Response.json({pendingTotal,reviewCount,outsideExternal,categories,confirmed,risks,urgent,pendingExternal:external.length,tasks,total:tasks[0]?.total??0,unlinked:unlinked.count,newApis,
    attacks:hours.reduce((n,h)=>n+h.attempts,blocked+impacts),attackHours,blocked,impacts,
  },{headers:{"Cache-Control":"no-store"}});
}
