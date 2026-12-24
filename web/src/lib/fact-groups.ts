import type { PrismaClient } from "@prisma/client";
import { QUERY_RULE, factCategory, type CategoryCounts } from "./risk-review";
import { buildFactListWhere, ELIGIBLE_FACT_WHERE, type FactFilterParams } from "./fact-eligibility";
import { apiDocsPath } from "./websec";

export interface FactPort {
  id: string;
  port: number;
  hits: number;
  documentPath?: string;
}

// Group only standard document entry points within the same application and review scope.
const documentSuffix=/\/(?:swagger-ui(?:\/index\.html|\.html)?|(?:v[23]\/)?api-docs|(?:swagger|openapi)\.(?:json|ya?ml))\/?$/i;

// Keep physical dispositions separate. Search also partitions by title to avoid hiding a match.
export async function factPortGroups(db: PrismaClient,searching=false) {
  const rows = await db.$queryRaw<{ leader:string; id:string; port:number; hits:number }[]>`
    WITH candidates AS (
      SELECT f.id, f."assetId", f."ruleId", f.status, f.severity, f.title, f."priorityScore",
             f."lastSeenAt", f."occurrenceCount" AS hits, a.method, a."normalizedPath",
             a."observedPort" AS port, min(e."matchedPaths"[1]) AS param,
             CASE WHEN r.code='SECRET_KEY_RESPONSE_LEAK' THEN min(e."maskedResponseSnippet") END AS preview
      FROM "RiskFact" f
      JOIN "RiskRule" r ON r.id=f."ruleId"
      JOIN "Asset" s ON s.id=f."assetId" AND NOT s."inventoryExcluded"
      JOIN "ApiEndpoint" a ON a.id=f."endpointId"
      LEFT JOIN "ApiRouteMap" m ON m."assetId"=a."assetId" AND a."resourceKind"='api'
      JOIN "FactEvidence" e ON e."factId"=f.id AND e."excludedAt" IS NULL
      WHERE f."excludedAt" IS NULL AND f.status<>'false_positive' AND f.source='passive_traffic'
      GROUP BY f.id, a.id, r.code, m."assetId"
      HAVING m."assetId" IS NULL AND ((r.code=${QUERY_RULE} AND bool_and(e."matchedDataTypes"=ARRAY['jwt']::text[]
                AND cardinality(e."matchedPaths")=1 AND e."matchedPaths"[1] LIKE '$.query.%')
         AND count(DISTINCT e."matchedPaths"[1])=1)
          OR (r.code='SECRET_KEY_RESPONSE_LEAK' AND a."resourceKind"='static'
              AND lower(a."normalizedPath") LIKE '%.js'
              AND bool_and(e."matchedDataTypes"=ARRAY['private_key']::text[]
                AND e."matchedPaths"=ARRAY['$raw']::text[] AND coalesce(e."maskedResponseSnippet",'')<>'')
              AND count(DISTINCT e."maskedResponseSnippet")=1))
      UNION ALL
      SELECT f.id,f."assetId",f."ruleId",f.status,f.severity,CASE WHEN ${searching} THEN f.title ELSE NULL END,f."priorityScore",f."lastSeenAt",
        f."occurrenceCount",i.method,i."normalizedPath",i."observedPort",NULL::text,NULL::text
      FROM "RiskFact" f JOIN "ApiIdentity" i ON i.id=f."endpointId" AND i.scope=-1
      JOIN "Asset" a ON a.id=f."assetId" AND NOT a."inventoryExcluded"
      JOIN "RiskRule" r ON r.id=f."ruleId"
      WHERE f."excludedAt" IS NULL AND f.status<>'false_positive' AND f.source='passive_traffic'
        AND EXISTS(SELECT FROM "FactEvidence" e WHERE e."factId"=f.id AND e."excludedAt" IS NULL
          AND (r.code<>'PATH_TRAVERSAL_OR_LFI' OR e."attackImpact" IS NOT NULL))
    ), ranked AS (
      SELECT id, port, hits, count(*) OVER g AS size,
        first_value(id) OVER (g ORDER BY "priorityScore" DESC, "lastSeenAt" DESC, id) AS leader
      FROM candidates
      WINDOW g AS (PARTITION BY "assetId","ruleId",method,"normalizedPath",param,status,severity,title,preview)
    )
    SELECT leader,id,port,hits FROM ranked WHERE size>1 ORDER BY port=0, port
  `;
  const groups = new Map<string,FactPort[]>();
  for (const {leader,...member} of rows) {
    const members=groups.get(leader) ?? [];
    members.push(member);
    groups.set(leader,members);
  }
  if (searching) return groups;
  const documents=await db.riskFact.findMany({
    where:{...ELIGIBLE_FACT_WHERE,source:"passive_traffic",endpoint:{method:"GET"},
      rule:{code:{in:["SENSITIVE_DEBUG_PATH_EXPOSED","API_DOCS_REVIEW"]},isBuiltin:true}},
    select:{id:true,assetId:true,status:true,severity:true,ruleId:true,occurrenceCount:true,
      endpoint:{select:{normalizedPath:true,observedPort:true,businessId:true}}},
    orderBy:[{priorityScore:"desc"},{lastSeenAt:"desc"},{id:"asc"}],
  });
  const groupedIds=new Set(rows.map(r=>r.id));
  const byApp=new Map<string,FactPort[]>();
  for (const fact of documents) {
    const {normalizedPath:path,observedPort:port,businessId}=fact.endpoint;
    if (groupedIds.has(fact.id) || !documentSuffix.test(path) || apiDocsPath(path)!=="docs") continue;
    const key=JSON.stringify([fact.assetId,businessId,port,path.replace(documentSuffix,""),fact.ruleId,fact.status,fact.severity]);
    const members=byApp.get(key) ?? [];
    members.push({id:fact.id,port,hits:fact.occurrenceCount,documentPath:path});
    byApp.set(key,members);
  }
  for (const members of byApp.values()) if (members.length>1) groups.set(members[0].id,members);
  return groups;
}

export function hiddenPortIds(groups:Map<string,FactPort[]>) {
  return [...groups].flatMap(([leader,members])=>members.filter(m=>m.id!==leader).map(m=>m.id));
}

// Apply the same port exclusions and filters as the list, before pagination.
// Attempts on watch are available in the event center without entering the vulnerability queue.
export async function categoryCounts(db:PrismaClient, filters:Omit<FactFilterParams,"kind">, hidden:string[]) {
  const base=buildFactListWhere(filters);
  const rows=await db.riskFact.groupBy({
    by:["ruleId","status"],
    where:{
      ...(hidden.length ? {id:{notIn:hidden}} : {}),
      ...(filters.status==="active" ? {OR:[base,buildFactListWhere({...filters,kind:"attack",status:"observing"})]} : base),
    },
    _count:true,
  });
  const rules=rows.length ? await db.riskRule.findMany({
    where:{id:{in:[...new Set(rows.map(r=>r.ruleId))]}},select:{id:true,code:true},
  }) : [];
  const codes=new Map(rules.map(r=>[r.id,r.code]));
  const counts:CategoryCounts={vulnerabilities:0,confirmed:0,potential:0,data:0,hardening:0,attack:0};
  for (const row of rows) {
    const code=codes.get(row.ruleId);
    if (code) counts[factCategory(row.status,code)]+=row._count;
  }
  counts.vulnerabilities=counts.confirmed+counts.potential;
  return counts;
}
