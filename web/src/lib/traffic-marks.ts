import { isIP } from "node:net";
import { Prisma, type TrafficMark } from "@prisma/client";
import { z } from "zod";
import { categories } from "./traffic-class";
import { configuredNetworks,internalHost } from "./internal-networks";

const scopes=["service","address","network","domain","process","session","source","endpoint","prefix","caller"] as const;
const value=z.string().trim().min(1).max(256).regex(/^[^\x00-\x1f\x7f]+$/);
const validIP=(ip:string)=>!!isIP(ip)&&!ip.includes("%");
const range=(s:string)=>{
  const [ip,bits,...extra]=s.split("/");
  return validIP(ip)&&!extra.length&&(bits===undefined||(/^[1-9]\d{0,2}$/.test(bits)&&+bits<=(isIP(ip)===4?32:128)));
};
export const apiScope=(scope:string)=>["source","endpoint","prefix","caller"].includes(scope);
export const specSchema=z.object({
  scope:z.enum(scopes),values:z.array(value).min(1).max(40),
  protocol:z.enum(["TCP","UDP"]).optional(),port:z.number().int().min(1).max(65535).optional(),host:value.optional(),endpoint:value.optional(),
  name:value.max(64),businessId:value.optional(),service:value.max(48).optional(),tags:z.array(value.max(24)).max(8),
  trust:z.enum(["known","watch","unknown"]),zone:z.enum(["auto","internal"]),category:z.enum(categories).optional(),
  note:value.max(240),
}).strict().refine(s=>{
  if(new Set(s.values).size!==s.values.length || (s.category&&!apiScope(s.scope)))return false;
  if(s.zone==="internal" && !["network","address"].includes(s.scope))return false;
  if(s.scope==="prefix"&&!s.host || s.scope==="caller"&&!s.endpoint)return false;
  if(s.scope==="service"&&(!s.port||!s.protocol))return false;
  return s.values.every(v=>{
    switch(s.scope){
      case "network":return v.includes("/")&&range(v);
      case "source":case "caller":return range(v);
      case "service":case "address":return validIP(v);
      case "session":return /^[a-f0-9]{32}:\d{1,4}$/.test(v);
      case "process":return /^[\w.+-]{1,32}$/.test(v);
      case "domain":return /^(?=.{1,253}$)[a-z0-9-]+(?:\.[a-z0-9-]+)+$/.test(v);
      case "prefix":return /^\/[^?#\s]*$/.test(v);
      case "endpoint":return /^[\w-]+$/.test(v);
    }
  });
});
export type MarkSpec=z.infer<typeof specSchema>;
type DB=Prisma.TransactionClient;
const priority={session:9,caller:8,endpoint:7,service:7,process:6,domain:5,address:4,source:4,prefix:3,network:2};
export function compileMark(row:TrafficMark){
  const spec=specSchema.parse(row.spec);
  const contains=["network","address","service"].includes(spec.scope)?configuredNetworks(spec.values.join(",")):null;
  return {...row,spec,contains};
}
export type Rule=ReturnType<typeof compileMark>;
export async function activeMarks(db:DB,agentId?:string){
  const rows=await db.trafficMark.findMany({where:{agentId:agentId||undefined,enabled:true,OR:[{until:null},{until:{gt:new Date()}}]},
    orderBy:[{updatedAt:"desc"},{id:"asc"}]});
  return rows.map(compileMark).sort((a,b)=>priority[b.spec.scope]-priority[a.spec.scope]);
}
type Peer={agentId:string;remote:string;protocol:string;port:number;at:Date;domain?:string|null;process?:string|null;session?:string};
export function matchesPeer(rule:Rule,p:Peer){
  if(rule.agentId!==p.agentId||rule.startsAt>p.at)return false;
  const s=rule.spec;
  switch(s.scope){
    case "session":return !!p.session&&s.values.includes(p.session);
    case "service":return s.port===p.port&&s.protocol===p.protocol&&!!rule.contains?.(p.remote);
    case "network":case "address":return !!rule.contains?.(p.remote);
    case "domain":return !!p.domain&&s.values.includes(p.domain);
    case "process":return !!p.process&&s.values.includes(p.process);
    default:return false;
  }
}
export function peerInfo(rules:Rule[],p:Peer){
  const hits=rules.filter(r=>matchesPeer(r,p));
  return {internal:internalHost(p.remote)||hits.some(r=>r.spec.zone==="internal"),mark:hits.at(0)?.spec,
    tags:[...new Set(hits.flatMap(r=>r.spec.tags))]};
}

// Only trusted peer/proxy addresses can establish a caller rule.
export function apiMatch(s:MarkSpec){
  switch(s.scope){
    case "source":case "caller":return Prisma.sql`v."sourceBasis" IN ('peer','proxy') AND
      ${s.scope==="caller"?Prisma.sql`v."endpointId"=${s.endpoint} AND`:Prisma.empty}
      CASE WHEN v.ip IS NOT NULL AND v.ip<>'' THEN v.ip::inet <<= ANY(${s.values}::inet[]) ELSE false END`;
    case "endpoint":return Prisma.sql`v."endpointId"=ANY(${s.values}::text[])`;
    case "prefix":return Prisma.sql`a.host=${s.host} AND (${Prisma.join(s.values.map(v=>{
      const path=v.replace(/\/+$/,"");
      return Prisma.sql`(e."normalizedPath"=${path} OR starts_with(e."normalizedPath",${path+"/"}))`;
    })," OR ")})`;
    default:return Prisma.sql`false`;
  }
}
export function markExpression(rules:Rule[]){
  const terms=rules.filter(r=>apiScope(r.spec.scope)).map(r=>Prisma.sql`WHEN v."agentId"=${r.agentId} AND v."occurredAt">=${r.startsAt} AND ${apiMatch(r.spec)} THEN ${r.id}`);
  return terms.length?Prisma.sql`CASE ${Prisma.join(terms," ")} END`:Prisma.sql`NULL::text`;
}

// Share only a business label. The original rule's trust, zone, tags and permissions
// must stay on its own node, even for two gateways serving the same backend.
export function peerBusiness(rules:Rule[],p:Peer,active:Set<string>,info=peerInfo(rules,p)){
  if(info.mark?.businessId)return {businessId:info.mark.businessId,origin:"local" as const};
  if(!info.internal)return;
  for(const scope of ["service","address"]){
    const ids=new Set<string>();
    for(const r of rules){
      if(!active.has(r.agentId)||r.spec.scope!==scope||!r.spec.businessId)continue;
      if(matchesPeer(r,{...p,agentId:r.agentId}))ids.add(r.spec.businessId);
    }
    if(ids.size>1)return {origin:"conflict" as const};
    if(ids.size)return {businessId:[...ids][0],origin:"shared" as const};
  }
}
