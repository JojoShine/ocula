import { apiTotals } from "@/lib/api-routing";
import { requireAdminSession } from "@/lib/api-auth";
import { unlinkedAlerts } from "@/lib/alert-scope";
import { ELIGIBLE_FACT_WHERE } from "@/lib/fact-eligibility";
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
  const [tasks,unlinked,newApis,attacks,confirmed]=await Promise.all([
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
    prisma.attackObservation.groupBy({by:["outcome"],where:{occurredAt:range,asset:{inventoryExcluded:false}},_count:true}),
    prisma.riskFact.count({where:{...ELIGIBLE_FACT_WHERE,status:"confirmed"}}),
  ]);
  return Response.json({confirmed,tasks,total:tasks[0]?.total??0,unlinked,newApis,
    attacks:attacks.reduce((n,row)=>n+row._count,0),
    blocked:attacks.find(row=>row.outcome==="blocked")?._count??0,
    impacts:attacks.find(row=>row.outcome==="impact")?._count??0,
  },{headers:{"Cache-Control":"no-store"}});
}
