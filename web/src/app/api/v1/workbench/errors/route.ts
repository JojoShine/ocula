import {businessVisit} from "@/lib/health-checks";
import { countedErrors,serverErrorPairs } from "@/lib/server-error-pairs";
import { Prisma,type ApiVisit } from "@prisma/client";
import { z } from "zod";
import { requireReadSession, jsonError } from "@/lib/api-auth";
import { assignEndpoint, businessRule } from "@/lib/business";
import { buildPaginationMeta } from "@/lib/pagination";
import prisma from "@/lib/prisma";
import { visitEvidence } from "@/lib/visit-evidence";

const id=z.string().min(1).max(128);
const params=z.object({
  at:z.coerce.number().int().positive(),
  minutes:z.coerce.number().refine(n=>[1,5,15,60,120,1440,10080].includes(n)),
  business:id.optional(),agent:id.optional(),endpoint:id.optional(),
  group:z.enum(["api","assigned","unassigned","static"]).default("api"),
  status:z.coerce.number().int().min(500).max(599).optional(),
  view:z.enum(["requests","raw"]).default("requests"),
  sort:z.enum(["count","rate","last","estimated"]).default("count"),
  page:z.coerce.number().int().min(1).max(100000).default(1),
}).strict();
type Query=z.infer<typeof params>;
type Summary={id:string;method:string;host:string;normalizedPath:string;observedPort:number;
  businessId:string|null;resourceKind:string;imageHint:boolean;known:number;code:number;hits:number;folded:number;paired:number;last:Date};
const send=(data:unknown)=>Response.json(data,{headers:{"Cache-Control":"private, no-store"}});
function period(q:Query){
  const start=new Date(q.at-q.minutes*60000),end=new Date(q.at);
  // The network chart uses [start, end); the two workbench views use (start, end].
  return q.agent?Prisma.sql`v."occurredAt">=${start} AND v."occurredAt"<${end} AND v."agentId"=${q.agent}`
    :Prisma.sql`v."occurredAt">${start} AND v."occurredAt"<=${end}`;
}

async function records(q:Query,endpointId:string,pairs:Map<string,string>){
  const source=Prisma.sql`FROM "ApiVisit" v JOIN "ApiEndpoint" e ON e.id=v."endpointId" JOIN "Asset" a ON a.id=e."assetId"
    WHERE ${businessVisit} AND v."endpointId"=${endpointId} AND NOT a."inventoryExcluded" AND ${period(q)}
      AND v."httpStatus" BETWEEN 500 AND 599 ${q.status?Prisma.sql`AND v."httpStatus"=${q.status}`:Prisma.empty}
      ${q.view==="raw"?Prisma.empty:countedErrors(pairs)}`;
  const [{total}]=await prisma.$queryRaw<{total:number}[]>`SELECT count(*)::int total ${source}`;
  const page=buildPaginationMeta(total,q.page,8);
  type Visit=Pick<ApiVisit,"id"|"endpointId"|"occurredAt"|"httpStatus"|"bytes"|"agentId"|"observedBy">;
  const visits=await prisma.$queryRaw<Visit[]>`
    SELECT v.id,v."endpointId",v."occurredAt",v."httpStatus",v.bytes,v."agentId",v."observedBy" ${source}
    ORDER BY v."occurredAt" DESC,v.id DESC LIMIT ${page.pageSize} OFFSET ${(page.page-1)*page.pageSize}`;
  const retained=new Set(pairs.values());
  const nodes=await prisma.agentNode.findMany({where:{id:{in:[...new Set(visits.map(v=>v.agentId))]}},select:{id:true,name:true}});
  const rows=await visitEvidence(visits.map(({observedBy,agentId,...v})=>({...v,
    node:nodes.find(n=>n.id===agentId)?.name??"历史节点",network:observedBy.includes("network"),
    folded:pairs.has(v.id),paired:retained.has(v.id),log:observedBy.some(s=>s.startsWith("log:"))})));
  return {...page,rows};
}
export type ErrorVisits=Awaited<ReturnType<typeof records>>;

async function report(q:Query,pairs:Map<string,string>){
  const raw=q.view==="raw";
  const groups=await prisma.businessSystem.findMany({select:{id:true,name:true,rules:true}});
  const systems=groups.map(s=>({...s,rules:businessRule.array().parse(s.rules)}));
  const names=new Map(groups.map(s=>[s.id,s.name]));
  const rows=await prisma.$queryRaw<Summary[]>`
    WITH observations AS (
      SELECT v."endpointId",v."httpStatus",v."occurredAt",v.id=ANY(${[...pairs.keys()]}::text[]) AS folded,
        v.id=ANY(${[...pairs.values()]}::text[]) AS paired
      FROM "ApiVisit" v WHERE ${businessVisit} AND ${period(q)}
    ), totals AS (
      SELECT v."endpointId", CASE WHEN v."httpStatus" BETWEEN 500 AND 599 THEN v."httpStatus" ELSE 0 END code,
        count(v."httpStatus") FILTER (WHERE ${raw} OR NOT folded)::int hits,
        max(v."occurredAt") FILTER (WHERE ${raw} OR NOT folded) last,
        count(*) FILTER (WHERE folded)::int folded,count(*) FILTER (WHERE paired)::int paired
      FROM observations v GROUP BY 1,2
    ), counts AS (
      SELECT *,sum(hits) OVER (PARTITION BY "endpointId")::int AS known FROM totals
    )
    SELECT e.id,e.method,a.host,e."normalizedPath",e."observedPort",e."businessId",e."resourceKind",
      (e."resourceKind"='api' AND e."responseKind" IS NULL AND e."responseKeysJson"='[]'::jsonb
        AND e.method IN ('GET','HEAD') AND e."normalizedPath" ~* '/(icons?|images?|img)/' AND e."normalizedPath" LIKE '%{redacted}%') AS "imageHint",
      c.known,c.code,c.hits,c.folded,c.paired,c.last
    FROM counts c JOIN "ApiEndpoint" e ON e.id=c."endpointId" JOIN "Asset" a ON a.id=e."assetId"
    WHERE c.code>0 AND NOT a."inventoryExcluded" AND e."resourceKind" IN ('api','static')`;
  const totals={api:0,assigned:0,unassigned:0,static:0};
  const codes=new Map<number,number>();
  const endpoints=new Map<string,Omit<Summary,"code"|"hits"|"folded"|"paired"|"last"> & {business:string|null;failures:number;paired:number;folded:number;last:number;codes:number[]}>();
  let possible=0;
  for(const {code,hits,folded,paired,last,...ep} of rows){
    const businessId=assignEndpoint(ep,systems).id;
    if(q.business && businessId!==q.business)continue;
    const kind=ep.resourceKind==="static"?"static":businessId?"assigned":"unassigned";
    totals[kind]+=hits;
    if(kind!=="static")totals.api+=hits;
    if(q.group==="api"?kind==="static":q.group!==kind)continue;
    if(!q.status || q.status===code)possible+=folded;
    if(!hits)continue;
    codes.set(code,(codes.get(code)??0)+hits);
    if(q.status && q.status!==code)continue;
    const row=endpoints.get(ep.id)??{...ep,businessId,business:businessId?names.get(businessId)??null:null,
      failures:0,paired:0,folded:0,last:0,codes:Array<number>()};
    row.failures+=hits;
    row.paired+=paired;
    row.folded+=folded;
    row.last=Math.max(row.last,+last);
    row.codes.push(code);
    endpoints.set(ep.id,row);
  }
  const sorted=[...endpoints.values()].map(ep=>({...ep,estimated:ep.failures-(raw?ep.folded:0)})).sort((a,b)=>
    (q.sort==="estimated"?b.estimated-a.estimated:0) ||
    (q.sort==="rate"?b.failures/b.known-a.failures/a.known:q.sort==="last"?b.last-a.last:0)
    || b.failures-a.failures || b.last-a.last || a.id.localeCompare(b.id));
  const page=buildPaginationMeta(sorted.length,q.page,10);
  const items=sorted.slice((page.page-1)*page.pageSize,page.page*page.pageSize).map(ep=>({...ep,
    codes:ep.codes.sort((a,b)=>a-b),possible:ep.folded+ep.paired}));
  return {...page,items,totals,possible,failures:sorted.reduce((s,e)=>s+e.failures,0),
    codes:[...codes].sort((a,b)=>a[0]-b[0])};
}
export type ErrorReport=Awaited<ReturnType<typeof report>>;

export async function GET(req:Request){
  const admin=await requireReadSession(req);
  if(!admin.ok)return admin.response;
  const q=params.safeParse(Object.fromEntries(new URL(req.url).searchParams)).data;
  if(!q || q.at>Date.now() || q.at<Date.now()-8*86400000 || (q.agent&&q.business))return jsonError("请刷新看板并检查筛选条件");
  if(q.agent && !await prisma.agentNode.findFirst({where:{id:q.agent,status:"active"},select:{id:true}}))return jsonError("节点不可用",404);
  const pairs=await serverErrorPairs(prisma,new Date(q.at-q.minutes*60000),new Date(q.at),q.agent);
  return send(q.endpoint?await records(q,q.endpoint,pairs):await report(q,pairs));
}
