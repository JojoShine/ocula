import {Prisma,type ApiVisit} from "@prisma/client";
import {z} from "zod";
import {jsonError,requireReadSession} from "@/lib/api-auth";
import {assignEndpoint,type BusinessRule} from "@/lib/business";
import {windowMs} from "@/lib/business-health";
import {businessEndpoints} from "@/lib/business-traffic";
import {ACTIONABLE_FACT_WHERE} from "@/lib/fact-eligibility";
import {businessVisit} from "@/lib/health-checks";
import {buildPaginationMeta} from "@/lib/pagination";
import prisma from "@/lib/prisma";
import {countedErrors,serverErrorPairs} from "@/lib/server-error-pairs";
import {visitEvidence} from "@/lib/visit-evidence";

const params=z.object({
  business:z.string().min(1).max(128),at:z.coerce.number().int().positive(),
  view:z.enum(["requests","failures","risks"]),page:z.coerce.number().int().positive().default(1),
}).strict();

async function read(q:z.infer<typeof params>){
  const [groups,all]=await Promise.all([
    prisma.businessSystem.findMany({select:{id:true,rules:true}}),businessEndpoints(prisma),
  ]);
  const systems=groups.map(g=>({...g,rules:g.rules as BusinessRule[]}));
  const endpoints=new Map(all.filter(e=>assignEndpoint(e,systems).id===q.business)
    .map(({id,host,method,normalizedPath,observedPort})=>[id,{id,host,method,normalizedPath,observedPort}]));
  const ids=[...endpoints.keys()];
  if(q.view==="risks"){
    const where={...ACTIONABLE_FACT_WHERE,endpointId:{in:ids}};
    const page=buildPaginationMeta(await prisma.riskFact.count({where}),q.page,10);
    const facts=await prisma.riskFact.findMany({where,skip:(page.page-1)*page.pageSize,take:page.pageSize,
      orderBy:[{priorityScore:"desc"},{lastSeenAt:"desc"},{id:"asc"}],
      select:{id:true,title:true,severity:true,lastSeenAt:true,endpointId:true}});
    return {...page,view:q.view,rows:facts.map(f=>({...f,lastSeenAt:f.lastSeenAt.toISOString(),endpoint:endpoints.get(f.endpointId)!}))} as const;
  }
  const start=new Date(q.at-windowMs),end=new Date(q.at);
  const pairs=await serverErrorPairs(prisma,start,end);
  const source=Prisma.sql`FROM "ApiVisit" v WHERE ${businessVisit} AND v."occurredAt">${start} AND v."occurredAt"<=${end}
    AND v."endpointId"=ANY(${ids}::text[]) ${countedErrors(pairs)}
    ${q.view==="failures"?Prisma.sql`AND v."httpStatus" BETWEEN 500 AND 599`:Prisma.empty}`;
  const [{total}]=await prisma.$queryRaw<{total:number}[]>`SELECT count(*)::int total ${source}`;
  const page=buildPaginationMeta(total,q.page,10);
  type Visit=Pick<ApiVisit,"id"|"endpointId"|"occurredAt"|"httpStatus"|"bytes"|"observedBy"|"sensitive"|"incomplete"|"passwordCheck"|"trafficClass">;
  const visits=await prisma.$queryRaw<Visit[]>`
    SELECT v.id,v."endpointId",v."occurredAt",v."httpStatus",v.bytes,v."observedBy",v.sensitive,v.incomplete,v."passwordCheck",v."trafficClass"
    ${source} ORDER BY v."occurredAt" DESC,v.id DESC LIMIT ${page.pageSize} OFFSET ${(page.page-1)*page.pageSize}`;
  const rows=await visitEvidence(visits.map(v=>({...v,endpoint:endpoints.get(v.endpointId)!})));
  return {...page,view:q.view,rows} as const;
}
export type BusinessRecords=Awaited<ReturnType<typeof read>>;

export async function GET(req:Request){
  const auth=await requireReadSession(req);
  if(!auth.ok)return auth.response;
  const q=params.safeParse(Object.fromEntries(new URL(req.url).searchParams)).data;
  if(!q||q.at>Date.now()||q.at<Date.now()-8*86400000)return jsonError("请刷新看板并检查筛选条件");
  return Response.json(await read(q),{headers:{"Cache-Control":"private, no-store"}});
}
