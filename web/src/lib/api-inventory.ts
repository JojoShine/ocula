import { visibleFields } from "./field-review";
import { Prisma } from "@prisma/client";
import prisma from "./prisma";
import { ACTIONABLE_FACT_WHERE } from "./fact-eligibility";
import { buildPaginationMeta } from "./pagination";
import { nodeLabels, type RouteMap } from "./api-routing";

export async function logicalPage(assetId:string,map:RouteMap,params:URLSearchParams,page:number,pageSize:number,packetIds?:string[]) {
  const groups=Prisma.sql`SELECT i."logicalId" id, array_agg(i.id ORDER BY i."observedPort") ids,
    max(e."lastSeenAt") latest, bool_or(i.scope=-1) mapped,
    count(DISTINCT e."authType")>1 AS mismatch
    FROM "ApiIdentity" i JOIN "ApiEndpoint" e ON e.id=i.id JOIN "Asset" a ON a.id=i."assetId"
    WHERE i."assetId"=${assetId} AND NOT a."inventoryExcluded"
    ${packetIds?Prisma.sql`AND i."logicalId"=ANY(${packetIds}::text[])`:Prisma.empty}
    GROUP BY 1 HAVING true
    ${params.get("shadow")==="1"?Prisma.sql`AND bool_or(e."isShadow")`:Prisma.empty}
    ${params.get("sensitive")==="1"?Prisma.sql`AND bool_or(EXISTS(SELECT FROM "SensitiveField" s WHERE s."endpointId"=i.id AND s."reviewState" IN ('active','confirmed')))`:Prisma.empty}
    ${params.get("mismatch")==="1"?Prisma.sql`AND count(DISTINCT e."authType")>1`:Prisma.empty}`;
  const [result]=await prisma.$queryRaw<{total:number;differences:number}[]>`
    SELECT count(*)::int total,count(*) FILTER (WHERE mismatch)::int differences FROM (${groups}) g`;
  const pagination=buildPaginationMeta(result.total,page,pageSize);
  const list=await prisma.$queryRaw<{id:string;ids:string[];mapped:boolean;mismatch:boolean}[]>`
    ${groups} ORDER BY latest DESC,id LIMIT ${pageSize} OFFSET ${(pagination.page-1)*pageSize}`;
  const ids=list.flatMap(g=>g.ids);
  const [items,agents,sources]=await Promise.all([
    prisma.apiEndpoint.findMany({where:{id:{in:ids},assetId,asset:{inventoryExcluded:false}},select:{
      id:true,method:true,normalizedPath:true,observedPort:true,authType:true,isShadow:true,hitCount:true,lastSeenAt:true,
      sensitiveFields:{where:visibleFields},riskFacts:{where:ACTIONABLE_FACT_WHERE,select:{ruleId:true,status:true,severity:true}},
    }}),
    prisma.agentNode.findMany({where:{id:{in:map.nodes.map(n=>n.agentId)}},select:{id:true,name:true}}),
    prisma.apiVisit.groupBy({by:["endpointId","agentId"],where:{endpointId:{in:ids}}}),
  ]);
  const byId=new Map(items.map(e=>[e.id,e]));
  const rows=list.flatMap(g=>{
    const peers=g.ids.flatMap(id=>byId.get(id)??[]);
    const leader=byId.get(g.id);
    if (!leader) return [];
    const fields=new Map<string,typeof leader.sensitiveFields[number]>();
    const members=peers.map(e=>{
      for(const f of e.sensitiveFields) {
        const key=JSON.stringify([f.direction,f.jsonPath,f.dataType]);
        const prior=fields.get(key);
        fields.set(key,prior ? {...prior,hitCount:prior.hitCount+f.hitCount,
          maxBatchCount:Math.max(prior.maxBatchCount,f.maxBatchCount),level:prior.level>f.level?prior.level:f.level,
          lastSeenAt:prior.lastSeenAt>f.lastSeenAt?prior.lastSeenAt:f.lastSeenAt} : f);
      }
      const nodes=g.mapped ? nodeLabels(map,agents,e.observedPort,sources.filter(v=>v.endpointId===e.id).map(v=>v.agentId)) : [];
      return {id:e.id,observedPort:e.observedPort,authType:e.authType,hitCount:e.hitCount,isShadow:e.isShadow,
        lastSeenAt:e.lastSeenAt,nodes,fields:e.sensitiveFields.map(({direction,jsonPath,dataType,hitCount})=>({direction,jsonPath,dataType,hitCount}))};
    });
    const {riskFacts:_,...row}=leader;
    return [{...row,observedPort:g.mapped?null:leader.observedPort,authType:g.mismatch?"mixed":leader.authType,
      members,entries:g.mapped?map.entries:[],isShadow:peers.some(e=>e.isShadow),hitCount:peers.reduce((n,e)=>n+e.hitCount,0),
      lastSeenAt:new Date(Math.max(...peers.map(e=>+e.lastSeenAt))),sensitiveFields:[...fields.values()].sort((a,b)=>b.level.localeCompare(a.level)),
      activeRiskFactsCount:new Set(peers.flatMap(e=>e.riskFacts.map(f=>[f.ruleId,f.status,f.severity].join(":")))).size}];
  });
  return {pagination,rows,differences:result.differences};
}
