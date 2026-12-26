import {businessVisit} from "@/lib/health-checks";
import { isIP } from "node:net";
import { Prisma } from "@prisma/client";
import { assignEndpoint,businessRule } from "./business";
import { captureScope } from "./unified-overlap";

export type ErrorObservation={
  id:string;agentId:string;source:string;ip:string|null;occurredAt:Date;method:string;
  normalizedPath:string;clientType:string;httpStatus:number;bytes:number;resourceKind:string;businessId:string|null;
};
type Bucket={logs:ErrorObservation[];wire:ErrorObservation[]};

// Mirror the access parser only for a lost static file name. A redaction
// elsewhere in a URL is not a wildcard for arbitrary API paths.
function comparisonPath(row:ErrorObservation){
  const path=row.normalizedPath;
  if(row.resourceKind==="static" && row.source==="network"){
    const name=path.slice(path.lastIndexOf("/")+1);
    if(name.length>=20 && /[0-9]/.test(name) && /[a-zA-Z]/.test(name))
      return path.slice(0,-name.length)+"{redacted}";
  }
  return path;
}

// Count pairs, never fuse evidence or delete a visit. Per-second queues preserve
// multiplicity when clients retry or fetch several resources in parallel.
export function pairErrors(rows:ErrorObservation[]){
  const groups=new Map<string,Map<number,Bucket>>();
  const pairs=new Map<string,string>();
  for(const row of rows){
    const path=comparisonPath(row);
    const masked=path.endsWith("/{redacted}");
    if(row.bytes<=0 || path.slice(0,path.lastIndexOf("/")).includes("{redacted}"))continue;
    if(masked && row.source==="network" && row.resourceKind!=="static")continue;
    const key=JSON.stringify([row.agentId,row.businessId,row.method,path,row.httpStatus,row.clientType,
      masked?"static":row.resourceKind]);
    const group=groups.get(key)??new Map<number,Bucket>();
    const second=Math.floor(+row.occurredAt/1000);
    const bucket=group.get(second)??{logs:[],wire:[]};
    (row.source==="network"?bucket.wire:bucket.logs).push(row);
    group.set(second,bucket);
    groups.set(key,group);
  }
  const order=(a:ErrorObservation,b:ErrorObservation)=>+a.occurredAt- +b.occurredAt||a.id.localeCompare(b.id);
  for(const group of groups.values()){
    const seconds=[...group.keys()].sort((a,b)=>a-b);
    for(const bucket of group.values()){
      bucket.wire.sort(order);
      bucket.logs.sort(order).reverse();
    }
    const used=new Set<string>();
    // Prefer an exact size before allowing the framing of one HTTP chunk.
    // Nginx logs the size line and trailing CRLFs, while the parser reads decoded bytes.
    // Reserve same-second matches first. Then consume the oldest eligible log
    // before it expires, leaving later logs available for the next burst.
    for(const offsets of [[0],[-1,1]]){
      for(const second of seconds)for(const offset of offsets){
        const wire=group.get(second)!.wire, logs=group.get(second+offset)?.logs;
        if(!wire.length || !logs?.length || new Set(logs.map(l=>l.source)).size!==1)continue;
        const peers=new Set(wire.map(w=>w.ip).filter(Boolean));
        const bySize=new Map<string,ErrorObservation[]>();
        for(const log of logs){
          if(pairs.has(log.id) || (!log.ip && peers.size>1))continue;
          const key=log.bytes+"/"+(log.ip??"");
          const list=bySize.get(key)??[];
          list.push(log);
          bySize.set(key,list);
        }
        for(const framed of [false,true])for(const w of wire){
          if(used.has(w.id))continue;
          // Access logs record completion, the network records request start.
          // Only allow a following second for API requests near the boundary.
          // Masked static paths can also straddle the preceding log second.
          if(w.resourceKind==="static"){
            if(offset!==0 && !comparisonPath(w).endsWith("/{redacted}"))continue;
          }else if(offset<0 || (offset===1 && +w.occurredAt%1000<750))continue;
          const size=framed?w.bytes+w.bytes.toString(16).length+9:w.bytes;
          const log=(w.ip && bySize.get(size+"/"+w.ip)?.pop()) || bySize.get(size+"/")?.pop();
          if(!log)continue;
          pairs.set(log.id,w.id);
          used.add(w.id);
        }
      }
    }
  }
  return pairs;
}

export async function serverErrorPairs(db:Prisma.TransactionClient,start:Date,end:Date,agentId?:string){
  const nodes=await db.agentNode.findMany({where:{id:agentId,mode:"unified"},select:{id:true,statsJson:true,logCollection:true}});
  const bindings=nodes.flatMap(node=>{
    const scope=captureScope(node);
    if(!scope?.fallbackIp || scope.hosts.length!==1 || isIP(scope.hosts[0]))return [];
    return [{agent:node.id,ip:scope.fallbackIp,host:scope.hosts[0],port:scope.port}];
  });
  if(!bindings.length)return new Map<string,string>();
  // Include adjacent seconds before applying the requested time bounds. A
  // single-minute chart and a full-day report must pick the same observation.
  const rows=await db.$queryRaw<(ErrorObservation & {host:string;observedPort:number;endpointId:string})[]>`
    SELECT v.id,v."agentId",v."endpointId",v."observedBy"[1] AS source,v.ip,v."occurredAt",v.bytes,
      v."clientType",v."httpStatus",e.method,e."normalizedPath",e."resourceKind",e."businessId",e."observedPort",a.host
    FROM "ApiVisit" v JOIN "ApiEndpoint" e ON e.id=v."endpointId" JOIN "Asset" a ON a.id=e."assetId"
    JOIN jsonb_to_recordset(${JSON.stringify(bindings)}::jsonb) AS b(agent text,ip text,host text,port int) ON b.agent=v."agentId"
    WHERE ${businessVisit} AND v."occurredAt" BETWEEN ${new Date(+start-3000)} AND ${new Date(+end+3000)}
      AND v."httpStatus" BETWEEN 500 AND 599 AND cardinality(v."observedBy")=1
      AND NOT a."inventoryExcluded" AND a.exposure<>'internal' AND e."resourceKind" IN ('api','static')
      AND ((v."observedBy"[1]='network' AND a.host=b.host AND e."observedPort"=b.port)
        OR (v."observedBy"[1] LIKE 'log:%' AND a.host=b.ip AND e."observedPort"=0 AND v.alerts='[]'::jsonb AND v.sensitive=0))`;
  if(!rows.length)return new Map<string,string>();
  const systems=(await db.businessSystem.findMany({select:{id:true,rules:true}}))
    .map(s=>({...s,rules:businessRule.array().parse(s.rules)}));
  const owners=new Map<string,ReturnType<typeof assignEndpoint>>();
  const eligible=rows.filter(row=>{
    const owner=owners.get(row.endpointId)??assignEndpoint(row,systems);
    owners.set(row.endpointId,owner);
    row.businessId=owner.id;
    return owner.reason!=="规则冲突";
  });
  return pairErrors(eligible);
}

export function countedErrors(pairs:Map<string,string>){
  return pairs.size?Prisma.sql`AND v.id <> ALL(${[...pairs.keys()]}::text[])`:Prisma.empty;
}
