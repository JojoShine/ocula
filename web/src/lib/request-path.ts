import {Prisma} from "@prisma/client";
import {isIP} from "node:net";
import {z} from "zod";
import {hopData,type HopData} from "./visit-hop";
import {activeMarks,peerInfo} from "./traffic-marks";
import {egressScope} from "./egress-scope";
import {day} from "./baseline-rules";
import {TRAVERSAL_RULE} from "./attack-outcome";
import {ELIGIBLE_FACT_WHERE} from "./fact-eligibility";

type DB=Prisma.TransactionClient;
const select={id:true,occurredAt:true,agentId:true,httpStatus:true,endpoint:{select:{
  normalizedPath:true,method:true,asset:{select:{host:true}},
}}} satisfies Prisma.ApiVisitSelect;
const available={endpoint:{asset:{inventoryExcluded:false,exposure:{not:"internal"}}}} satisfies Prisma.ApiVisitWhereInput;
function summary(v:Prisma.ApiVisitGetPayload<{select:typeof select}>){
  return {id:v.id,at:v.occurredAt.toISOString(),host:v.endpoint.asset.host,method:v.endpoint.method,
    path:v.endpoint.normalizedPath,status:v.httpStatus};
}
const historical=z.object({targetIp:z.string().ip(),targetPort:z.number().int().positive().max(65535),
  peerIp:z.string().ip().nullable().optional(),durationMs:z.number().nonnegative().nullable().optional()});
type Key={requestKey:string|null;traceKey:string|null};
export function consistentKeys(a:Key,b:Key){
  if(a.requestKey&&b.requestKey&&a.requestKey!==b.requestKey)return false;
  if(a.traceKey&&b.traceKey&&a.traceKey!==b.traceKey)return false;
  return !!(a.requestKey&&a.requestKey===b.requestKey||a.traceKey&&a.traceKey===b.traceKey);
}

export function followsHop(from:string,next:string,a:HopData,b:HopData){
  // A gateway may observe both sides of its own proxy connection.
  if(from===next)return a.target?.ip===from&&b.peer===from&&!!b.target&&b.target.ip!==from;
  const destinations=[...(a.attempts??[]),...(a.target?[a.target]:[])].filter(t=>t.ip===next);
  if(!destinations.length)return false;
  if(b.peer===next)return !!b.target&&b.target.ip!==next;
  return b.peer===from&&(!b.target||b.target.ip===next&&destinations.some(t=>t.port===b.target?.port));
}

export async function requestPath(db:DB,id:string){
  const v=await db.apiVisit.findFirst({where:{id,...available},select:{...select,ip:true,sourceBasis:true,peerIp:true,
    backendPort:true,backendPath:true,observedBy:true,hops:{orderBy:{at:"asc"},take:12}}});
  if(!v)return null;
  const nodes=await db.$queryRaw<{id:string;name:string;ip:string|null}[]>`
    SELECT id,name,"statsJson"#>>'{host,interfaceIp}' ip FROM "AgentNode" WHERE status='active'`;
  const node=nodes.find(n=>n.id===v.agentId);
  if(!node)return null;
  const at=+v.occurredAt;
  const observations=v.hops.map(h=>({source:h.source==="network"?"network":"log",time:h.at.toISOString(),...hopData.parse(h.data)}));
  if(!observations.some(o=>o.target)){
    const old=await db.attackObservation.findFirst({where:{
      occurredAt:{gte:new Date(at-2000),lte:new Date(at+2000)},sourceKind:"agent",
      AND:[{trace:{path:["visitId"],equals:id}},{trace:{path:["agentId"],equals:v.agentId}}]},
      orderBy:[{occurredAt:"asc"},{id:"asc"}],select:{trace:true}});
    const t=historical.safeParse(old?.trace).data;
    if(t)observations.push({source:"archive",time:v.occurredAt.toISOString(),peer:t.peerIp??undefined,
      durationMs:t.durationMs??undefined,target:{ip:t.targetIp,port:t.targetPort}});
  }
  const targets=new Set(observations.flatMap(o=>[...(o.attempts??[]).map(a=>a.ip),...(o.target?[o.target.ip]:[])]));
  // A shared identifier is not sufficient. Require a matching host boundary,
  // a narrow time range and an active agent. Keep separate candidate hops.
  const related:(ReturnType<typeof summary>&{node:string;ip:string})[]=[];
  const keys:Prisma.VisitHopWhereInput[]=v.hops.flatMap(h=>[
    ...(h.requestKey?[{requestKey:h.requestKey}]:[]),...(h.traceKey?[{traceKey:h.traceKey}]:[]),
  ]);
  if(keys.length&&targets.size){
    const matches=await db.visitHop.findMany({where:{OR:keys,at:{gte:new Date(at-5000),lte:new Date(at+5000)},
      visitId:{not:id},visit:{...available,agentId:{in:nodes.filter(n=>n.ip&&targets.has(n.ip)).map(n=>n.id)}}},
      orderBy:[{at:"asc"},{visitId:"asc"}],take:25,select:{data:true,requestKey:true,traceKey:true,visit:{select}}});
    for(const m of matches){
      const next=nodes.find(n=>n.id===m.visit.agentId);
      const from=node.ip,to=next?.ip;
      if(!to||!from||!next)continue;
      const d=hopData.parse(m.data);
      if(!v.hops.some((h,i)=>consistentKeys(h,m)&&followsHop(from,to,observations[i],d)))continue;
      if(related.some(x=>x.id===m.visit.id))continue;
      related.push({...summary(m.visit),node:next.name,ip:to});
      if(related.length>=6)break;
    }
  }
  const candidates:{ip:string;port:number;at:string;process:string|null;service?:string}[]=[];
  const port=v.backendPort;
  const recorded=[...targets].some(ip=>ip!==node.ip);
  let truncated=false;
  if(!recorded&&at>=Date.now()-7*day){
    const [scope,rules]=await Promise.all([egressScope(db),activeMarks(db,v.agentId)]);
    const list=await db.egressSample.findMany({where:{...scope.samples,agentId:v.agentId,
      protocol:"TCP",port:port??undefined,first:{lte:new Date(at+1000)},
      at:{gte:new Date(at-1000),lte:new Date(at+601000)},tx:{gt:0}},
      select:{agentId:true,remote:true,protocol:true,port:true,process:true,at:true,domain:true},
      take:101,orderBy:[{at:"asc"},{subject:"asc"}]});
    truncated=list.length>100;
    for(const r of list.slice(0,100)){
      const info=peerInfo(rules,r);
      if(!info.internal||candidates.some(c=>c.ip===r.remote&&c.port===r.port))continue;
      if(candidates.length>=6){truncated=true;break;}
      candidates.push({ip:r.remote,port:r.port,at:r.at.toISOString(),process:r.process,service:info.mark?.name});
    }
  }
  const paired=v.observedBy.length>1;
  const joined=paired&&v.hops.length===v.observedBy.length&&v.hops.every(h=>consistentKeys(h,v.hops[0]));
  return {...summary(v),node:node.name,ip:node.ip,source:v.ip,basis:v.sourceBasis,peer:v.peerIp,
    backendPath:v.backendPath,backendPort:v.backendPort,observations,paired,joined,related,candidates,truncated};
}
export type PathDetail=NonNullable<Awaited<ReturnType<typeof requestPath>>>;
export type PathList={rows:(ReturnType<typeof summary>&{basis:string})[];total:number};

export async function signalRequests(db:DB,signalId:string,page:number):Promise<PathList|null>{
  const s=await db.incidentSignal.findUnique({where:{id:signalId},select:{kind:true,sourceId:true,endpoints:true,observedAt:true,openedAt:true,lastSeenAt:true}});
  if(!s||!["traffic","risk"].includes(s.kind))return null;
  const skip=(page-1)*10;
  if(s.kind==="risk"){
    const fact=await db.riskFact.findFirst({where:{id:s.sourceId,...ELIGIBLE_FACT_WHERE},select:{source:true,rule:{select:{code:true}}}});
    if(!fact)return {rows:[],total:0};
    const impact=fact.source==="passive_traffic"&&fact.rule.code===TRAVERSAL_RULE;
    // Count distinct retained visits, not the number of evidence rows linked to each visit.
    return visitList(db,Prisma.sql`v.id IN (SELECT e."visitId" FROM "FactEvidence" e
      WHERE e."factId"=${s.sourceId} AND e."excludedAt" IS NULL AND e."visitId" IS NOT NULL
        AND e."occurredAt" BETWEEN ${new Date(+s.openedAt-300000)} AND ${s.lastSeenAt}
        AND (NOT ${impact} OR e."attackImpact" IS NOT NULL))`,Prisma.sql`'风险证据关联'`,skip);
  }
  return visitList(db,Prisma.sql`v."occurredAt" BETWEEN ${new Date(+s.observedAt-300000)} AND ${s.observedAt}
    AND v."httpStatus" BETWEEN 500 AND 599 AND
    (ep.method||' '||a.host||CASE WHEN ep."observedPort">0 THEN ':'||ep."observedPort"::text ELSE '' END||ep."normalizedPath")=ANY(${s.endpoints}::text[])`,
    Prisma.sql`'事件窗口内同接口 5xx'`,skip);
}
async function visitList(db:DB,where:Prisma.Sql,basis:Prisma.Sql,skip:number,joins=Prisma.empty,priority=Prisma.empty):Promise<PathList>{
  const rows=await db.$queryRaw<(Omit<PathList["rows"][number],"at">&{at:Date;total:number})[]>`
    SELECT v.id,v."occurredAt" at,a.host,ep.method,ep."normalizedPath" path,v."httpStatus" status,${basis} AS basis,
      count(*) OVER()::int total FROM "ApiVisit" v JOIN "ApiEndpoint" ep ON ep.id=v."endpointId"
      JOIN "Asset" a ON a.id=ep."assetId" JOIN "AgentNode" n ON n.id=v."agentId"
    ${joins}
    WHERE n.status='active' AND NOT a."inventoryExcluded" AND a.exposure<>'internal' AND ${where}
    ORDER BY ${priority} v."occurredAt" DESC,v.id DESC LIMIT 10 OFFSET ${skip}`;
  return {rows:rows.map(({total,at,...r})=>({...r,at:at.toISOString()})),total:rows[0]?.total??0};
}

export async function relationRequests(db:DB,agentId:string,ip:string,port:number,page:number,days:number):Promise<PathList|null>{
  if(!isIP(ip))return null;
  const from=new Date(Date.now()-days*day),subject="TCP / "+ip+" / "+port;
  const sample=await db.egressSample.findFirst({where:{...(await egressScope(db)).samples,agentId,subject,at:{gte:from}},orderBy:{at:"desc"}});
  if(!sample||!peerInfo(await activeMarks(db,agentId),sample).internal)return null;
  const target=JSON.stringify({ip,port});
  const joins=Prisma.sql`
    LEFT JOIN LATERAL (
      SELECT bool_or(h.data->'target' @> ${target}::jsonb OR h.data->'attempts' @> ${JSON.stringify([{ip,port}])}::jsonb) hit,
        bool_or(jsonb_array_length(h.data->'attempts')>0 OR h.data#>>'{target,ip}' IS DISTINCT FROM n."statsJson"#>>'{host,interfaceIp}'
          AND h.data ? 'target') recorded
      FROM "VisitHop" h WHERE h."visitId"=v.id
    ) hop ON true
    LEFT JOIN (
      SELECT DISTINCT ON (av.id) av.id,o.trace->>'targetIp' AS ip,o.trace->>'targetPort' AS port
      FROM "AttackObservation" o JOIN "ApiVisit" av ON av.id=o.trace->>'visitId'
      WHERE o."occurredAt">=${new Date(+from-2000)} AND o."sourceKind"='agent'
        AND o.trace->>'agentId'=${agentId} AND av."agentId"=${agentId} AND o.trace->>'targetPort' IS NOT NULL
        AND o."occurredAt" BETWEEN av."occurredAt"-interval '2 seconds' AND av."occurredAt"+interval '2 seconds'
      ORDER BY av.id,o."occurredAt",o.id
    ) old ON old.id=v.id`;
  const exact=Prisma.sql`(hop.hit IS TRUE OR (old.ip=${ip} AND old.port=${String(port)}) IS TRUE)`;
  return visitList(db,Prisma.sql`v."agentId"=${agentId} AND v."occurredAt">=${from} AND
    (${exact} OR ((v."backendPort" IS NULL OR v."backendPort"=${port}) AND hop.recorded IS NOT TRUE
      AND (old.ip IS NULL OR old.ip=n."statsJson"#>>'{host,interfaceIp}')
      AND v."occurredAt" <@ (SELECT range_agg(tsrange(greatest(e.first-interval '1 second',e.at-interval '601 seconds'),
          e.at+interval '1 second','[]')) FROM "EgressSample" e WHERE e."agentId"=${agentId} AND e.subject=${subject}
          AND e.at>=${new Date(+from-1000)} AND e.tx>0 AND e.first<=e.at)))`,
    Prisma.sql`CASE WHEN ${exact} THEN '目标地址匹配' ELSE '同期通信 · 未确认' END`,(page-1)*10,
    joins,Prisma.sql`${exact} DESC,`);
}
