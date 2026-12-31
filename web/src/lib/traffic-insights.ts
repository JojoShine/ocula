import { egressScope } from "./egress-scope";
import { learningGate } from "./baseline-admission";
import type { Prisma } from "@prisma/client";
import { activeMarks,peerInfo,peerBusiness,markExpression } from "./traffic-marks";
import { internalHost } from "./internal-networks";

type DB=Prisma.TransactionClient;
type Base={agentId:string;subject:string;median:number;windows:number;days:number};
const minute=60000;
export const routeKey=(r:{agentId:string;subject:string})=>r.agentId+"/"+r.subject;
export async function outboundBases(tx:DB,now:number,agent=""){
  // Ignore the current hour and unresolved or confirmed anomalies when learning.
  const rows=await tx.$queryRaw<Base[]>`WITH history AS (
    SELECT e."agentId",e.subject,date_bin('5 minutes',e.at,timestamp '2000-01-01') bucket,sum(e.tx) amount
    FROM "EgressSample" e WHERE e.at>${new Date(now-7*1440*minute)} AND e.at<${new Date(now-60*minute)}
      AND (${agent}='' OR e."agentId"=${agent})
      AND ${learningGate("network",undefined,now)}
      AND NOT EXISTS(SELECT FROM "FlowWindow" fw WHERE fw."agentId"=e."agentId" AND fw."batchId"=e."batchId" AND (fw.skipped>0 OR fw.omitted>0))
      AND NOT EXISTS(SELECT FROM "ObservationRisk" r WHERE r.kind='egress' AND r."agentId"=e."agentId"
        AND r.subject=e.subject AND r.status IN ('open','confirmed','allowed') AND e.at BETWEEN r."firstAt" AND r."lastAt")
    GROUP BY 1,2,3)
    SELECT "agentId",subject,count(*)::int AS windows,count(DISTINCT (bucket+interval '8 hours')::date)::int AS days,
      percentile_cont(0.5) WITHIN GROUP(ORDER BY amount)::float8 median FROM history GROUP BY 1,2`;
  return new Map(rows.map(r=>[routeKey(r),r]));
}
export function volumeDeviation(bytes:number,b?:Base){
  return !!b&&b.days>=3&&b.windows>=6&&bytes>=5*1048576&&bytes>=Math.max(1,b.median)*4;
}
type Link={agentId:string;subject:string;at:Date;remote:string;port:number;protocol:string;domain:string|null;process:string|null;
  tx:number;rx:number;recent:number;groups:number;total:number};
export async function insights(db:DB,agent:string,page:number,q:string,mode:string,active:Set<string>){
  const now=Date.now();
  const rules=await activeMarks(db,mode==="links"?undefined:agent);
  if(mode==="suggest"){
    type Item={agentId:string;host:string;prefix:string;ip:string|null;clientType:string;n:number;apiCount:number;total:number};
    const rows=await db.$queryRaw<Item[]>`WITH pending AS (
      SELECT v."agentId",a.host,'/'||split_part(e."normalizedPath",'/',2) prefix,
        CASE WHEN v."sourceBasis" IN ('proxy','peer') THEN v.ip END ip,v."clientType",v."endpointId",${markExpression(rules)} rule
      FROM "ApiVisit" v JOIN "ApiEndpoint" e ON e.id=v."endpointId" JOIN "Asset" a ON a.id=e."assetId"
      JOIN "AgentNode" n ON n.id=v."agentId"
      WHERE v."occurredAt">${new Date(now-1440*minute)} AND v."classReason"<>'' AND v."trafficClass"='unknown'
        AND n.status='active' AND NOT a."inventoryExcluded" AND (${agent}='' OR v."agentId"=${agent})
        AND strpos(lower(a.host||e."normalizedPath"||coalesce(v.ip,'')),lower(${q}))>0)
      SELECT "agentId",host,prefix,ip,"clientType",count(*)::int n,count(DISTINCT "endpointId")::int "apiCount",count(*) OVER()::int total
      FROM pending WHERE rule IS NULL GROUP BY 1,2,3,4,5 ORDER BY n DESC,1,2,3,4,5 LIMIT 12 OFFSET ${(page-1)*12}`;
    const peers=await db.$queryRaw<{agentId:string;host:string;prefix:string;category:string;n:number}[]>`
      SELECT v."agentId",a.host,'/'||split_part(e."normalizedPath",'/',2) prefix,min(v."trafficClass") category,count(*)::int n
      FROM "ApiVisit" v JOIN "ApiEndpoint" e ON e.id=v."endpointId" JOIN "Asset" a ON a.id=e."assetId"
      WHERE v."occurredAt">${new Date(now-1440*minute)} AND v."classReason"<>'' AND v."trafficClass"<>'unknown'
        AND v."classConfidence"<>'low' AND NOT a."inventoryExcluded" AND a.host=ANY(${rows.map(r=>r.host)}::text[])
        AND (${agent}='' OR v."agentId"=${agent})
      GROUP BY 1,2,3 HAVING count(*)>=10 AND count(DISTINCT v."trafficClass")=1`;
    return {rows:rows.map(r=>{
      const hint=peers.find(p=>p.agentId===r.agentId&&p.host===r.host&&p.prefix===r.prefix);
      if(hint&&r.prefix!=="/")return {...r,category:hint.category,reason:"同节点、域名、前缀有 "+hint.n+" 次较高置信度访问归类一致，请核实来源"};
      const local=!!r.ip&&internalHost(r.ip);
      const category=/^\/(health|healthz|ready|ping|metrics)$/i.test(r.prefix)?"health":
        local&&/^\/(internal|rpc|intranet|feign)$/i.test(r.prefix)?"internal":
        /^\/(openapi|webhook|partner|callback)$/i.test(r.prefix)?"partner":
        /^\/(app|wx|mobile|mini|user)$/i.test(r.prefix)?"user":"unknown";
      return {...r,category,reason:category==="unknown"?"仅有重复访问特征，请核实调用方":(local?"内网来源及":"")+"路径前缀提示，需核实用途"};
    }),total:rows[0]?.total??0};
  }
  if(mode==="quality"){
    const rows=await db.$queryRaw`SELECT n.id AS "agentId",n."flowDNS",n."flowProcess",n."flowEpoch" IS NOT NULL AS enabled,
      sum(f.skipped)::float8 skipped,sum(f.omitted)::float8 omitted,count(f.at)::int windows,max(f.at) latest,
      sum(x.n)::int n,sum(x.dns)::int dns,sum(x.proc)::int proc,sum(x.outgoing)::int outgoing,sum(x.short)::int short
      FROM "AgentNode" n LEFT JOIN "FlowWindow" f ON f."agentId"=n.id AND f.at>${new Date(now-15*minute)}
      LEFT JOIN LATERAL (SELECT count(*) n,count(t->>'domain') dns,count(t->>'process') proc,
      count(*) FILTER(WHERE t->>'direction' IN ('out','udp_out')) outgoing,
      count(*) FILTER(WHERE (t->>'last')::bigint-(t->>'first')::bigint<1000) short
      FROM jsonb_array_elements(f.rows) t) x ON true
      WHERE n.status='active' AND n.mode='unified' AND (${agent}='' OR n.id=${agent})
      GROUP BY n.id ORDER BY n.id`;
    return {rows};
  }
  const scope=await egressScope(db);
  const rows=await db.$queryRaw<Link[]>`SELECT e."agentId",subject,remote,port,protocol,max(at) at,
      CASE WHEN count(DISTINCT domain)=1 AND count(domain)=count(*) THEN min(domain) END AS domain,
      CASE WHEN count(DISTINCT process)=1 AND count(process)=count(*) THEN min(process) END AS process,
      sum(tx)::float8 tx,sum(rx)::float8 rx,coalesce(sum(tx) FILTER(WHERE at>${new Date(now-5*minute)}),0)::float8 recent,
      sum(groups)::int groups,count(*) OVER()::int AS total FROM "EgressSample" e JOIN "AgentNode" n ON n.id=e."agentId"
      WHERE ${scope.sql} AND at>${new Date(now-1440*minute)} AND n.status='active' AND (${agent}='' OR e."agentId"=${agent})
        AND strpos(lower(subject||coalesce(domain,'')||coalesce(process,'')),lower(${q}))>0
      GROUP BY 1,2,3,4,5 ORDER BY tx DESC,1,2 LIMIT 12 OFFSET ${(page-1)*12}`;
  const bases=await outboundBases(db,now,agent);
  return {rows:rows.map(r=>{
    const base=bases.get(routeKey(r));
    const info=peerInfo(rules,r);
    return {...r,...info,owner:peerBusiness(rules,r,active,info),base,deviation:volumeDeviation(r.recent,base)};
  }),total:rows[0]?.total??0};
}
