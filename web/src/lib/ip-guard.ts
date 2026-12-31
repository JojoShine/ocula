import {createHash} from "node:crypto";
import {isIP} from "node:net";
import {Prisma,type GuardEntry} from "@prisma/client";
import {internalHost} from "./internal-networks";

export const digest=(value:string)=>createHash("sha256").update(value).digest("hex");
export const active=(now:Date)=>({OR:[{until:null},{until:{gt:now}}]});
const syncWindow=18000;
export const online=(last:Date|null,now:Date)=>!!last&&+now-+last<syncWindow;
export const eligible={inventoryExcluded:false,status:{not:"ignored"},exposure:{not:"internal"}};

export function address(value:string){
  if(value.includes("%")||!isIP(value))return null;
  return isIP(value)===4?value:new URL("http://["+value+"]").hostname.slice(1,-1);
}

export function localEntry(ip:string){
  return (process.env.OCULA_LOCAL_HOPS??"").split(",").some(s=>address(s.trim().split("@").pop()??"")===ip)||
    (process.env.OCULA_NODE_IP_MAP??"").split(",").some(s=>address(s.trim().split("=")[2]??"")===ip);
}

export function protectedIP(ip:string){
  if(internalHost(ip))return true;
  const reserved=ip.includes(":")?!/^[23][a-f0-9]{3}:/.test(ip)||/^2001:db8:/.test(ip):
    /^(0\.|192\.0\.(0|2)\.|198\.(18\.|19\.|51\.100\.)|203\.0\.113\.|22[4-9]\.|2[34]\d\.|25[0-5]\.)/.test(ip);
  return reserved || (process.env.OCULA_TRUSTED_PROXY_HOPS??"").split(",")
    .some(h=>address(h.trim().split("@").pop()??"")===ip);
}

export function policy(entries:GuardEntry[],now:Date){
  const blocks=entries.flatMap(e=>e.until&&e.until>now&&(e.mode==="both"||e.mode==="nginx")&&
    address(e.ip)===e.ip&&!protectedIP(e.ip)?[{ip:e.ip,mode:e.mode,until:Math.floor(+e.until/1000)}]:[])
    .sort((a,b)=>a.ip.localeCompare(b.ip));
  return {blocks,revision:digest(JSON.stringify(blocks))};
}

// Agents acknowledge a whole policy. An older receipt can still prove an exact
// subset when the only difference is newly appended blocks in this sync window.
export function policyReceipts(entries:GuardEntry[],now:Date){
  const current=policy(entries,now);
  const created=new Map(entries.map(e=>[e.ip,+e.createdAt]));
  const cutoff=+now-syncWindow;
  const revisions=new Map([[current.revision,current.blocks]]);
  let expanded=false;
  function lookup(revision?:string|null){
    if(!revision)return;
    if(!expanded&&revision!==current.revision){
      expanded=true;
      const recent=new Set(current.blocks.map(b=>created.get(b.ip)!).filter(t=>t>cutoff));
      for(const time of recent){
        const previous=current.blocks.filter(b=>created.get(b.ip)!<time);
        revisions.set(digest(JSON.stringify(previous)),previous);
      }
    }
    return revisions.get(revision);
  }
  return {current,lookup};
}

type Source={host:string;ip:string;hits:number;direct:boolean;last:Date};
export async function candidates(tx:Prisma.TransactionClient,now:Date,only?:{host:string;ip:string}){
  const start=new Date(+now-300000);
  // A visit may trigger the internal detector and several CRS rules. Count it once.
  const rows=await tx.$queryRaw<Source[]>(Prisma.sql`
    WITH hits AS (
      SELECT o."assetId",o."sourceIp" ip,o."occurredAt" at,
        coalesce(e."visitId",o.id) visit,
        coalesce(o."sourceBasis"='peer' AND o.trace->>'peerIp'=o."sourceIp"
          AND o.trace->>'invalid'='false' AND o.trace->'forwarded'='[]'::jsonb
          AND o.trace->>'realIp' IS NULL,false) direct
      FROM "AttackObservation" o LEFT JOIN "FactEvidence" e ON e.id=o."evidenceId"
      LEFT JOIN "RiskFact" r ON r.id=e."factId"
      WHERE e."excludedAt" IS NULL AND r."excludedAt" IS NULL AND r.status IS DISTINCT FROM 'false_positive'
        AND o."occurredAt" BETWEEN ${start} AND ${now} AND o."sourceKind"='agent'
        AND o."ruleCode"='SQLI_ATTACK_DETECTED' AND o."sourceBasis" IN ('peer','proxy')
      UNION ALL
      SELECT f."assetId",v.ip,v."occurredAt",v.id,
        coalesce(v."sourceBasis"='peer' AND v."peerIp"=v.ip AND v."proxyRouteId" IS NULL,false)
      FROM "ApiVisit" v JOIN "FactEvidence" e ON e."visitId"=v.id
      JOIN "RiskFact" f ON f.id=e."factId" AND f."endpointId"=v."endpointId"
      JOIN "ExternalAlert" x ON x.id=e."maskedRequestJson"->>'externalAlert' AND x."factId"=f.id
      WHERE v."occurredAt" BETWEEN ${start} AND ${now} AND v."sourceBasis" IN ('peer','proxy')
        AND x.provider='crs' AND x."ruleKey" ~ '^942[0-9]{3}$' AND x.status='linked'
        AND f."excludedAt" IS NULL AND f.status<>'false_positive' AND e."excludedAt" IS NULL
    )
    SELECT a.host,h.ip,count(DISTINCT h.visit)::int hits,bool_and(h.direct) direct,max(h.at) AS last
    FROM hits h JOIN "Asset" a ON a.id=h."assetId"
    WHERE NOT a."inventoryExcluded" AND a.status<>'ignored' AND a.exposure<>'internal' AND h.ip IS NOT NULL
      ${only?Prisma.sql`AND a.host=${only.host} AND h.ip=${only.ip}`:Prisma.empty}
    GROUP BY a.host,h.ip HAVING count(DISTINCT h.visit)>=10
    ORDER BY hits DESC,last DESC,a.host,h.ip LIMIT 100`);
  return rows.filter(r=>address(r.ip)===r.ip&&!protectedIP(r.ip));
}

export async function guardBody(req:Request){
  if(!/^application\/json(?:;|$)/i.test(req.headers.get("content-type")??""))return;
  const reader=req.body?.getReader();
  if(!reader)return;
  const chunks:Uint8Array[]=[];
  let size=0;
  for(;;){
    const {value,done}=await reader.read();
    if(done)break;
    if((size+=value.length)>2048){await reader.cancel();return;}
    chunks.push(value);
  }
  try{return JSON.parse(Buffer.concat(chunks).toString()) as unknown;}catch{return;}
}
