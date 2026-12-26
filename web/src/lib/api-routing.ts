import {healthEndpointSql} from "@/lib/health-checks";
import { Prisma } from "@prisma/client";
import { z } from "zod";

const listener=z.object({agentId:z.string().min(1).max(128),port:z.number().int().min(1).max(65535)}).strict();
export const mappingSchema=z.object({
  entries:z.array(z.string().regex(/^https?:[1-9]\d{0,4}$/).refine(s=>Number(s.split(":")[1])<=65535)).min(1).max(16),
  nodes:z.array(listener).min(1).max(32),
  includeUnknown:z.boolean(),
}).strict().refine(m=>new Set(m.entries).size===m.entries.length &&
  new Set(m.nodes.map(n=>n.agentId+":"+n.port)).size===m.nodes.length);
export type RouteMap=z.infer<typeof mappingSchema> & {revision:string};
export type RouteAgent={id:string;name:string};
export type ApiMemberInfo={id:string;observedPort:number;authType:string;hitCount:number;isShadow:boolean;
  nodes:string[];fields:{direction:string;jsonPath:string;dataType:string;hitCount:number}[];lastSeenAt:Date|string};

export async function routeMap(db:Prisma.TransactionClient,assetId:string) {
  const [row]=await db.$queryRaw<RouteMap[]>`SELECT entries,nodes,"includeUnknown",revision FROM "ApiRouteMap" WHERE "assetId"=${assetId}`;
  return row ?? null;
}

export function nodeLabels(map:RouteMap, agents:RouteAgent[], port:number, sources:string[]) {
  return map.nodes.filter(n=>port ? n.port===port && (!sources.length || sources.includes(n.agentId)) : sources.includes(n.agentId))
    .map(n=>(agents.find(a=>a.id===n.agentId)?.name ?? "已移除节点")+":"+n.port);
}

export async function apiPeers(db:Prisma.TransactionClient,id:string) {
  const rows=await db.$queryRaw<{id:string}[]>`
    SELECT b.id FROM "ApiMember" a JOIN "ApiMember" b USING ("assetId",method,"normalizedPath",scope)
    WHERE a.id=${id} ORDER BY b.id`;
  return rows.length ? rows.map(r=>r.id) : [id];
}

export async function apiTotals(db:Prisma.TransactionClient,since?:Date) {
  const [counts]=await db.$queryRaw<{total:number;shadow:number}[]>`
    SELECT count(*)::int AS total,count(*) FILTER (WHERE shadow)::int AS shadow FROM (
      SELECT i."logicalId",bool_or(e."isShadow") shadow
      FROM "ApiIdentity" i JOIN "ApiEndpoint" e ON e.id=i.id JOIN "Asset" a ON a.id=i."assetId"
      WHERE NOT a."inventoryExcluded" AND NOT ${healthEndpointSql} GROUP BY 1
      ${since ? Prisma.sql`HAVING min(e."firstSeenAt") >= ${since} AND min(e."firstSeenAt") <= ${new Date()}` : Prisma.empty}
    ) t`;
  return counts;
}
