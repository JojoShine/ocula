import {attackOrigin} from "@/lib/attack-origin";
import {requireReadSession} from "@/lib/api-auth";
import {entriesOf,latest} from "@/lib/knowledge";
import {componentInventory,indexChecks,passiveSignals,stage} from "@/lib/passive-analysis";
import {entryTopic,ruleTopic} from "@/lib/passive-topics";
import {buildPaginationMeta,parsePaginationParams} from "@/lib/pagination";
import prisma from "@/lib/prisma";

export async function GET(req:Request){
  const auth=await requireReadSession(req);
  if(!auth.ok)return auth.response;
  const params=new URL(req.url).searchParams;
  const {page,pageSize}=parsePaginationParams(params,{maxPageSize:50});
  const sources=await prisma.knowledgeEdition.findMany({distinct:["source"],orderBy:{id:"desc"},select:{source:true}});
  const source=params.get("source")||sources[0]?.source;
  const [edition,signals,inventory,attacks]=await Promise.all([
    source?latest(prisma,source):null,passiveSignals(prisma),componentInventory(prisma),
    prisma.$queryRaw<{attempt:number;blocked:number;impact:number}[]>`
      SELECT count(*) FILTER (WHERE o.outcome='attempt')::int AS attempt,
             count(*) FILTER (WHERE o.outcome='blocked')::int AS blocked,
             count(*) FILTER (WHERE o.outcome='impact')::int AS impact
      FROM "AttackObservation" o JOIN "Asset" a ON a.id=o."assetId"
      LEFT JOIN "FactEvidence" e ON e.id=o."evidenceId" LEFT JOIN "RiskFact" f ON f.id=e."factId"
      WHERE o."sourceKind"='agent' AND NOT a."inventoryExcluded" ${attackOrigin()} AND a.status <> 'ignored'
        AND o."occurredAt" BETWEEN CURRENT_TIMESTAMP - INTERVAL '24 hours' AND CURRENT_TIMESTAMP
        AND (o."evidenceId" IS NULL OR (e."excludedAt" IS NULL AND f."excludedAt" IS NULL AND f.status <> 'false_positive'))`,
  ]);
  const entries=edition?entriesOf(edition.entries):[];
  const byTopic=new Map<string,number>();
  const checks=indexChecks(entries);
  for(const item of entries){
    const key=entryTopic(item);
    if(key)byTopic.set(key,(byTopic.get(key)??0)+1);
  }
  const counts={watch:0,suspected:0,confirmed:0};
  const filter=params.get("stage"),topic=params.get("topic");
  const filtered=signals.filter(s=>{
    if(topic && ruleTopic(s.code)!==topic)return false;
    const level=stage(s);
    counts[level]++;
    return !filter||level===filter;
  });
  const pagination=buildPaginationMeta(filtered.length,page,pageSize);
  const start=(pagination.page-1)*pageSize;
  const rows=filtered.slice(start,start+pageSize).map(s=>{
    const key=ruleTopic(s.code);
    const matched=checks(s);
    return {id:s.id,host:s.host,method:s.method,path:s.path,stage:stage(s),name:s.name,topic:key,
      count:s.count,last:s.last.toISOString(),references:key?byTopic.get(key)??0:0,
      matches:matched.length,suggestions:matched.slice(0,3).map(item=>({id:item.id,name:item.name,remediation:item.remediation}))};
  });
  return Response.json({rows,pagination,counts,attacks:attacks[0],inventory,sources:sources.map(s=>s.source),
    source:edition?.source,version:edition?.version,catalog:entries.length,classified:[...byTopic.values()].reduce((n,v)=>n+v,0),
    checks:entries.filter(item=>item.passive).length},{headers:{"Cache-Control":"private, no-store"}});
}
