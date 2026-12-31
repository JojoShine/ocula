import { routeMap } from "./api-routing";
import { isIP } from "node:net";
import type { AgentNode, ApiEndpoint, Prisma } from "@prisma/client";
import { z } from "zod";
import { collections } from "./agent-log-sources";
import { moduleStatus } from "./agent-policy";
import { parseAssetAuthority } from "./asset-host";
import type { IngestEvent } from "./protocol";

export interface CaptureScope {
  port: number;
  hosts: string[];
  fallbackIp?: string;
}

// Only a single, explicitly monitored listener can supply a missing Host port.
export function captureScope(agent: Pick<AgentNode, "statsJson" | "logCollection">): CaptureScope | undefined {
  const modules = z.object({ modules: moduleStatus }).safeParse(agent.statsJson).data?.modules;
  if (!modules?.applied.network) return;
  const listener=modules.portInventory?.active.join(",")??modules.ports;
  if (!/^\d{1,5}$/.test(listener)) return;
  const port = Number(listener);
  if (!port || port > 65535) return;
  const hosts = new Set<string>();
  const ips = new Set<string>();
  for (const file of collections(agent.logCollection)) {
    const address = file.host && parseAssetAuthority(file.host);
    if (!address) continue;
    if (address.port === port) hosts.add(address.host);
    if (!address.port && isIP(address.host)) ips.add(address.host);
  }
  if (!hosts.size) return;
  return {port, hosts:[...hosts], fallbackIp:ips.size === 1 ? [...ips][0] : undefined};
}

const select = {id:true,ip:true,sourceBasis:true,peerIp:true, endpointId:true, resumed:true, bytes:true} as const;
export type Observation = Prisma.ApiVisitGetPayload<{select:typeof select}>;

// Pair one observation per source. A repeat from the same file or the wire
// must remain a separate visit, even when its timestamp has second precision.
export async function findOverlap(tx: Prisma.TransactionClient, agentId: string, endpointId: string | undefined,
  event: IngestEvent, source: string, host: string, port: number, method: string, normalizedPath: string,
  scope?: CaptureScope,assetId?:string): Promise<Observation | null> {
  const second = Math.floor(Date.parse(event.occurredAt)/1000)*1000;
  const network = source === "network";
  const {requestKey,traceKey}=event.requestPath??{};
  const conflicts:Prisma.VisitHopWhereInput[]=[];
  if(requestKey)conflicts.push({requestKey:{not:requestKey}});
  if(traceKey)conflicts.push({traceKey:{not:traceKey}});
  const where: Prisma.ApiVisitWhereInput = {
    ...(conflicts.length&&{hops:{none:{OR:conflicts}}}),
    ...(event.sourceIp&&{OR:[{ip:null},{ip:event.sourceIp}]}),
    agentId, httpStatus:event.statusCode, bytes:event.responseBytes,
    occurredAt:{gte:new Date(second),lt:new Date(second+1000)},
    observedBy:{isEmpty:false}, NOT:{observedBy:{has:source}},
  };
  const orderBy: Prisma.ApiVisitOrderByWithRelationInput[] = [{occurredAt:"asc"},{id:"asc"}];
  if (endpointId) {
    const exact = await tx.apiVisit.findFirst({where:{...where,endpointId},orderBy,select});
    if (exact) return exact;
    // Some dedicated log formats omit byte counts and report zero. Never
    // treat two positive but different lengths as the same response.
    if (scope?.port === port && scope.hosts.includes(host) && (network || event.responseBytes === 0)) {
      const partial = await tx.apiVisit.findFirst({where:{
        ...where,endpointId,bytes:network ? 0 : {gt:0},
        ...(!network && {observedBy:{has:"network"}}),
      },orderBy,select});
      if (partial) return partial;
    }
  }

  // Only pair complementary sources on one mapped agent. Two real requests on
  // different replicas may have identical timestamps, paths and response sizes.
  if (assetId && event.responseBytes>0 && event.sourceIp && scope?.hosts.includes(host)) {
    const map=await routeMap(tx,assetId);
    if (map?.nodes.some(n=>n.agentId===agentId && n.port===scope.port)) {
      const ports=new Set([scope.port,...map.entries.map(p=>Number(p.split(":")[1]))]);
      if (map.includeUnknown) ports.add(0);
      if (ports.delete(port)) {
        const pairs=await tx.apiVisit.findMany({where:{
          ...where,ip:event.sourceIp,
          ...(network ? {alerts:{equals:[]}} : {observedBy:{has:"network"}}),
          endpoint:{assetId,method,normalizedPath,resourceKind:"api",observedPort:{in:[...ports]}},
        },take:2,select});
        if (pairs.length===1) return pairs[0];
      }
    }
  }

  // A general access file without Host uses its configured IP. Cross that
  // boundary only for a unique, byte-exact match on the same listener.
  if (!scope?.fallbackIp || event.responseBytes <= 0) return null;
  if (network ? (host === scope.fallbackIp || (port && port !== scope.port) ||
    (!scope.hosts.includes(host) && !isIP(host))) : (host !== scope.fallbackIp || port !== 0)) return null;
  const candidates = await tx.apiVisit.findMany({
    where:{
      ...where,
      ...(network ? {alerts:{equals:[]}} : {observedBy:{has:"network"}}),
      endpoint:{
        method,normalizedPath,observedPort:network ? 0 : {in:[0,scope.port]},
        asset:{host:network ? scope.fallbackIp : {not:scope.fallbackIp},inventoryExcluded:false,exposure:{not:"internal"}},
      },
    },
    select:{...select,endpoint:{select:{asset:{select:{host:true}}}}},take:2,
  });
  if (candidates.length !== 1) return null;
  const candidate = candidates[0];
  const peer = candidate.endpoint.asset.host;
  return network || scope.hosts.includes(peer) || isIP(peer) ? candidate : null;
}

// When a log arrived first, the network observation supplies the actual
// authority. Transfer the provisional hit without moving unrelated history.
export async function removeFallbackHit(tx: Prisma.TransactionClient, visit: Observation, status: number) {
  const [row] = await tx.$queryRaw<{hitCount:number;avgResponseBytes:number;statusCodesJson:unknown}[]>`
    SELECT "hitCount","avgResponseBytes","statusCodesJson" FROM "ApiEndpoint" WHERE id=${visit.endpointId} FOR UPDATE`;
  const codes = z.record(z.number()).parse(row.statusCodesJson);
  if (!row.hitCount || !codes[status]) throw new Error("Missing provisional endpoint hit");
  if (--codes[status] === 0) delete codes[status];
  const hits = row.hitCount - 1;
  await tx.apiEndpoint.update({where:{id:visit.endpointId},data:{
    hitCount:hits, statusCodesJson:codes,
    avgResponseBytes:hits ? Math.max(0, Math.round((row.avgResponseBytes*row.hitCount-visit.bytes)/hits)) : 0,
  }});
  await tx.graphEdge.updateMany({
    where:{fromType:"asset",relation:"EXPOSES",toType:"endpoint",toId:visit.endpointId,weight:{gt:0}},
    data:{weight:{decrement:1}},
  });
}

// The stored average is rounded. Use exact bytes for short, fully retained
// histories so repeated zero-length placeholders do not accumulate rounding error.
export async function matchedAverage(tx: Prisma.TransactionClient, endpoint: ApiEndpoint, before: number, after: number) {
  if (before === after) return endpoint.avgResponseBytes;
  if (endpoint.hitCount <= 500) {
    const { _count, _sum } = await tx.apiVisit.aggregate({
      where:{endpointId:endpoint.id}, _count:true, _sum:{bytes:true},
    });
    if (_count === endpoint.hitCount && _count) return Math.round(((_sum.bytes ?? 0) + after - before) / _count);
  }
  return Math.round(endpoint.avgResponseBytes + (after - before) / Math.max(1, endpoint.hitCount));
}
