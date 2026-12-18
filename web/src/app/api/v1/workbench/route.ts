import { apiTotals } from "@/lib/api-routing";
import { requireAdminSession } from "@/lib/api-auth";
import { unlinkedAlerts } from "@/lib/alert-scope";
import { ACTIONABLE_FACT_WHERE } from "@/lib/fact-eligibility";
import prisma from "@/lib/prisma";

type Task = {
  id:string; businessName:string; importance:string; stage:string; assignee:string|null;
  openedAt:Date; endedAt:Date|null; title:string; severity:string; uncertain:boolean; total:number;
};

async function outsideIncidents() {
  const {hosts,facts}=await unlinkedAlerts();
  const [resources,risks]=await Promise.all([
    prisma.hostAlert.count({where:hosts}),prisma.riskFact.count({where:facts}),
  ]);
  return resources+risks;
}

export async function GET(req:Request) {
  const auth=requireAdminSession(req);
  if (!auth.ok) return auth.response;
  const now=new Date();
  const range={gte:new Date(+now-86400000),lte:now};
  // Rank across all open cases before limiting. Ended signals cannot outrank live ones.
  const [tasks,unlinked,newApis,hours,facts]=await Promise.all([
    prisma.$queryRaw<Task[]>`
      SELECT i.id, i."businessName", i.importance, i.stage, i.assignee, i."openedAt", i."endedAt",
             s.title, s.severity, s.uncertain, count(*) OVER ()::int AS total
      FROM "Incident" i
      JOIN LATERAL (
        SELECT title, severity, uncertain,
          CASE severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 ELSE 1 END AS weight
        FROM "IncidentSignal" WHERE "incidentId" = i.id
        ORDER BY ("endedAt" IS NULL) DESC, weight DESC, "lastSeenAt" DESC, id LIMIT 1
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
      WHERE NOT a."inventoryExcluded" AND o."occurredAt" BETWEEN ${range.gte} AND ${now}
      GROUP BY 1`,
    prisma.riskFact.groupBy({by:["status","severity"],where:ACTIONABLE_FACT_WHERE,_count:true}),
  ]);
  const attackHours=Array.from({length:24},(_,slot)=>({at:+range.gte+slot*3600000,attempts:0,blocked:0,impacts:0}));
  for(const {slot,...counts} of hours) Object.assign(attackHours[slot],counts);
  const blocked=hours.reduce((n,h)=>n+h.blocked,0);
  const impacts=hours.reduce((n,h)=>n+h.impacts,0);
  const confirmed=facts.reduce((n,f)=>f.status==="confirmed"?n+f._count:n,0);
  const risks=facts.reduce((n,f)=>n+f._count,0);
  const urgent=facts.reduce((n,f)=>["critical","high"].includes(f.severity)?n+f._count:n,0);
  return Response.json({confirmed,risks,urgent,tasks,total:tasks[0]?.total??0,unlinked,newApis,
    attacks:hours.reduce((n,h)=>n+h.attempts,blocked+impacts),attackHours,blocked,impacts,
  },{headers:{"Cache-Control":"no-store"}});
}
