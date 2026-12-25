import { countedErrors,serverErrorPairs } from "@/lib/server-error-pairs";
import { requireReadSession } from "@/lib/api-auth";
import { assignEndpoint,businessRule } from "@/lib/business";
import { businessEndpoints } from "@/lib/business-traffic";
import { ACTIONABLE_FACT_WHERE } from "@/lib/fact-eligibility";
import prisma from "@/lib/prisma";

type Traffic={requests:number;known:number;failures:number;sensitive:number;bytes:number};
const empty=()=>({requests:0,known:0,failures:0,sensitive:0,bytes:0,risks:0});

export async function GET(req:Request){
  const auth=await requireReadSession(req);
  if(!auth.ok)return auth.response;
  const params=new URL(req.url).searchParams;
  const business=params.get("business"),hours=params.get("hours");
  const headers={"Cache-Control":"no-store"};
  if(!business&&hours===null){
    const businesses=await prisma.businessSystem.findMany({orderBy:{name:"asc"},select:{id:true,name:true}});
    return Response.json({businesses},{headers});
  }
  if(!hours||!["1","24","168"].includes(hours))return Response.json({error:"请选择统计时段"},{status:400});
  const systems=business?(await prisma.businessSystem.findMany({select:{id:true,rules:true}}))
    .map(s=>({id:s.id,rules:businessRule.array().parse(s.rules)})):[];
  if(business&&!systems.some(s=>s.id===business))return Response.json({error:"业务系统不存在"},{status:404});

  const now=new Date(),since=new Date(+now-Number(hours)*3600000);
  const pairs=await serverErrorPairs(prisma,since,now);
  const [endpoints,traffic,facts]=await Promise.all([
    businessEndpoints(prisma),
    prisma.$queryRaw<(Traffic&{endpointId:string})[]>`
      SELECT "endpointId", count(*)::int requests, count("httpStatus")::int known,
        count(*) FILTER (WHERE "httpStatus" BETWEEN 500 AND 599)::int failures,
        count(*) FILTER (WHERE sensitive>0)::int sensitive, sum(bytes)::float8 bytes
      FROM "ApiVisit" v WHERE "occurredAt">${since} AND "occurredAt"<=${now} ${countedErrors(pairs)} GROUP BY 1`,
    prisma.riskFact.groupBy({by:["endpointId"],where:{...ACTIONABLE_FACT_WHERE,lastSeenAt:{gt:since,lte:now}},_count:true}),
  ]);
  const visits=new Map(traffic.map(v=>[v.endpointId,v]));
  const risks=new Map(facts.map(f=>[f.endpointId,f._count]));
  const groups=new Map<string,ReturnType<typeof empty>&{path:string}>();
  const total=empty();
  for(const e of endpoints){
    const v=visits.get(e.id),count=risks.get(e.id)??0;
    if(!v&&!count||business&&assignEndpoint(e,systems).id!==business)continue;
    const port=e.routeScope>0?":"+e.routeScope:"";
    const row=groups.get(e.logicalId)??{...empty(),path:e.method+" "+e.host+port+e.normalizedPath};
    groups.set(e.logicalId,row);
    for(const item of [total,row]){
      item.risks+=count;
      if(v){
        item.requests+=v.requests;item.known+=v.known;item.failures+=v.failures;
        item.sensitive+=v.sensitive;item.bytes+=v.bytes;
      }
    }
  }
  const rows=[...groups.values()];
  const operation=rows.filter(r=>r.requests).sort((a,b)=>b.requests-a.requests).slice(0,10);
  const security=rows.filter(r=>r.risks||r.sensitive).sort((a,b)=>b.risks-a.risks||b.sensitive-a.sensitive).slice(0,10);
  return Response.json({total,operation,security,at:now},{headers});
}
