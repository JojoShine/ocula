import {createHash} from "node:crypto";
import {Prisma} from "@prisma/client";
import {healthEndpointSql} from "./health-checks";
import {addSource,webSource} from "./review-sources";
import {attackOrigin} from "./attack-origin";
import {probeGroups,frequency,type Probe,type Review} from "./review";
import {TRAVERSAL_RULE} from "./attack-outcome";

export const digestKey=(...parts:unknown[])=>createHash("sha256").update(JSON.stringify(parts)).digest("hex");
export function observationTitle(kind:string){
  return kind==="landed"?"落地文件命中威胁特征":kind==="url"?"请求携带可疑链接":kind==="inbound"?"访问来源关联威胁情报":
    kind==="malware"?"运行程序命中威胁特征":kind==="intel"?"外联目标命中威胁情报":kind==="reading"?"敏感读取":kind==="baseline"?"基线偏离":"异常外联";
}
export function observationKey(o:{agentId:string;kind:string;subject:string;status:string}){
  return "observation:"+digestKey(o.kind,o.agentId,o.subject,["allowed","dismissed"].includes(o.status)?"done":"active");
}
export const reviewStart=()=>Date.parse(process.env.OCULA_REVIEW_FROM??"");
export const enabled=()=>Number.isFinite(reviewStart())&&reviewStart()<=Date.now();
export function group(id:string,domain:Review["domain"],title:string,target:string,first:number,last:number):Review{
  return {id,domain,title,target,first,last,count:1,priority:1,state:"pending",verdict:"证据不足",
    sources:[],details:[],links:[],facts:[],alerts:[],origins:[],history:[]};
}
const sensitive="(^|/)([.]env([.][^/]*)?|[.]git|[.]svn|[.]aws|[.]ssh|etc/(passwd|shadow)|wp-admin|wp-login[.]php|phpmyadmin|actuator/(env|heapdump)|server-status|web[.]config|backup[.]sql|WEB-INF|[.][.])(/|$)";
const windowMs=300000;

export async function derive(tx:Prisma.TransactionClient,now:number,lookback:number){
  const from=new Date(now-lookback),until=new Date(now);
  const result:Review[]=[];
  // Use a stable visit ID where available. A matching IP and timestamp alone are never a request ID.
  const rows=await tx.$queryRaw<Probe[]>`
    WITH audit AS (
      SELECT o.id,o."occurredAt" AS ts,o."sourceIp" AS ip,o."sourceBasis" AS basis,a.host,o."observedPort" AS port,
        coalesce(o.trace->>'agentId','') AS agent,o."normalizedPath" AS path,o."httpStatus" AS status,o.blocked,
        coalesce(o.trace->>'visitId',o.trace->>'captureId',o.id) AS request,'probe' AS rule,o.trace->>'visitId' IS NULL AS legacy,
        coalesce(o."sourceBasis"='peer' AND o.trace->>'peerIp'=o."sourceIp" AND o.trace->>'invalid'='false'
          AND o.trace->'forwarded'='[]'::jsonb AND o.trace->>'realIp' IS NULL,false) AS direct
      FROM "AttackObservation" o JOIN "Asset" a ON a.id=o."assetId"
      WHERE o."occurredAt" BETWEEN ${from} AND ${until} AND NOT a."inventoryExcluded"
        AND o."ruleCode"=${TRAVERSAL_RULE} AND o.outcome<>'impact' AND o."evidenceId" IS NULL ${attackOrigin()}
    ), visits AS (
      SELECT v.id,v."occurredAt",v.ip,v."sourceBasis",a.host,e."observedPort",v."agentId",e."normalizedPath",
        v."httpStatus",false,v.id,'probe',false,
        v."sourceBasis"='peer' AND v."peerIp"=v.ip AND v."proxyRouteId" IS NULL
      FROM "ApiVisit" v JOIN "ApiEndpoint" e ON e.id=v."endpointId" JOIN "Asset" a ON a.id=e."assetId"
      WHERE v."occurredAt" BETWEEN ${from} AND ${until} AND NOT a."inventoryExcluded"
        AND e."normalizedPath" ~* ${sensitive} AND v."trafficClass"<>'health' AND NOT ${healthEndpointSql}
        AND (v.ip IS NULL OR (v.ip !~ '^(127[.]|::1$|::ffff:(127[.]|7f))' AND v.ip<>a.host AND NOT ((v."agentId"||'@'||v.ip)=ANY(${localHops()}::text[]))))
        AND NOT EXISTS(SELECT 1 FROM "FactEvidence" x WHERE x."visitId"=v.id AND x."attackImpact" IS NOT NULL)
        AND NOT EXISTS(SELECT 1 FROM audit o WHERE o.request=v.id OR (
          o.legacy AND o.ts=v."occurredAt" AND o.agent=v."agentId" AND o.port=e."observedPort"
          AND o.host=a.host AND o.path=e."normalizedPath" AND o.ip=v.ip AND o.status=v."httpStatus"
          AND (SELECT count(*) FROM "ApiVisit" p WHERE p."endpointId"=v."endpointId" AND p."occurredAt"=v."occurredAt"
            AND p."agentId"=v."agentId" AND p.ip=v.ip AND p."httpStatus"=v."httpStatus")=1))
    )
    SELECT id,extract(epoch FROM ts)::float8*1000 AS at,ip,basis,host,port,agent,path,status,blocked,request,rule,direct
    FROM (SELECT * FROM audit UNION ALL SELECT * FROM visits) q ORDER BY ts DESC,id LIMIT 20001`;
  const requests=new Map<string,Review>();
  for(const g of probeGroups(rows)){
    const x=g.events[0],last=g.events[g.events.length-1];
    const r=group("probe:"+digestKey(x.agent,x.host,x.port,g.trusted?x.ip:x.id),"web","敏感路径探测",x.host+(x.port?":"+x.port:""),x.at,last.at);
    r.state=g.state;r.count=g.count;r.blocked=g.blocked;r.priority=g.state==="pending"?1:0;
    r.verdict=g.blocked===g.count?"已拦截":"仅尝试";
    addSource(r,webSource(x.host,x.ip,g.trusted?x.basis:"unknown",g.events.every(e=>e.direct)));
    r.sources=["访问记录",x.agent||"入口未归属"];
    r.details=[(g.trusted?"可信来源":"来源未核实")+" · "+new Set(g.events.map(e=>e.path)).size+" 个路径 · 明确拦截 "+g.blocked+" 次",
      ...g.events.map(e=>new Date(e.at).toLocaleString("zh-CN",{timeZone:"Asia/Shanghai"})+" · "+e.path+" · HTTP "+(e.status??"未知")+(e.blocked?" · 已拦截":"")+" · "+e.id)];
    for(const event of g.events)requests.set(event.request,r);
    result.push(r);
  }
  const third=await tx.externalAlert.findMany({where:{probeVisitId:{not:null},status:{in:["pending","observing"]},receivedAt:{gte:from}},select:{probeKey:true,provider:true,probeVisitId:true}});
  const attached=new Map<string,number>();
  for(const a of third){
    const r=requests.get(a.probeVisitId!);
    if(!r||!a.probeKey)continue;
    if(!r.sources.includes(a.provider))r.sources.push(a.provider);
    if(!r.links.includes("external:"+a.probeKey))r.links.push("external:"+a.probeKey);
    attached.set(a.probeKey,1+(attached.get(a.probeKey)??0));
  }
  const end=Math.floor(now/windowMs)*windowMs;
  const rates=await tx.$queryRaw<{id:string;host:string;method:string;path:string;ip:string;counts:number[];agent:string;direct:boolean}[]>`
    WITH samples AS (
      SELECT v."endpointId" AS id,v."agentId" AS agent,v.ip,
        floor(extract(epoch FROM (${new Date(end)}::timestamp-v."occurredAt"))/300)::int AS slot,count(*)::int AS hits,
        bool_and(coalesce(v."sourceBasis"='peer' AND v."peerIp"=v.ip AND v."proxyRouteId" IS NULL,false)) AS direct
      FROM "ApiVisit" v JOIN "ApiEndpoint" e ON e.id=v."endpointId"
      WHERE v."occurredAt">${new Date(end-14*windowMs)} AND v."occurredAt"<=${new Date(end)}
        AND NOT v.incomplete AND e."resourceKind"='api' AND v."sourceBasis" IN ('peer','proxy')
        AND v.ip !~ '^(127[.]|::1$|::ffff:(127[.]|7f))' AND NOT ((v."agentId"||'@'||v.ip)=ANY(${localHops()}::text[]))
        AND v."trafficClass"<>'health' AND NOT ${healthEndpointSql} AND v."trafficClass" NOT IN ('scheduled','scanner','bot')
      GROUP BY 1,2,3,4
    )
    SELECT s.id,a.host,e.method,e."normalizedPath" AS path,s.ip,s.agent,array_agg(s.hits ORDER BY s.slot) AS counts,bool_and(s.direct) AS direct
    FROM samples s JOIN "ApiEndpoint" e ON s.id=e.id JOIN "Asset" a ON e."assetId"=a.id
    WHERE NOT a."inventoryExcluded" AND s.ip<>a.host
    GROUP BY s.id,a.host,e.method,e."normalizedPath",s.ip,s.agent
    HAVING count(*) FILTER(WHERE slot IN (0,1) AND hits>=10)=2`;
  for(const v of rates){
    const r=group("rate:"+digestKey(v.id,v.ip,v.agent),"api","接口持续高频访问",v.method+" "+v.host+v.path,end-600000,end);
    if(!frequency(v.path,v.counts)){r.state="watch";r.priority=0}
    addSource(r,webSource(v.host,v.ip,v.direct?"peer":"proxy",v.direct));r.count=v.counts[0]+v.counts[1];r.sources=["业务访问",v.agent];
    r.details=["近两个完整窗口（从新到旧） "+v.counts.slice(0,2).join(" / ")+" 次","此前有效窗口 "+(v.counts.slice(2).join(" / ")||"不足")+" · 至少 4 个参考窗口，达到中位数 3 倍并超过分类门槛","接口 "+v.id];
    result.push(r);
  }
  return {rows:result,truncated:rows.length>20000,attached};
}
function localHops(){
  return [process.env.OCULA_TRUSTED_PROXY_HOPS,process.env.OCULA_LOCAL_HOPS].flatMap(v=>v?.split(",")??[]).map(s=>s.trim()).filter(Boolean);
}

// Keep a minimal trigger record when the query window moves on. Raw requests remain under source retention.
export async function retainTriggers(tx:Prisma.TransactionClient,now:number){
  if(!enabled())return;
  const sample=await derive(tx,now,2*windowMs);
  const data=sample.rows.filter(r=>r.state==="pending"&&r.last>=reviewStart()).map(r=>({
    id:"trigger-"+digestKey(r.id,Math.floor(r.last/windowMs)),actor:"system",action:"review.threshold",
    targetType:"review_trigger",targetId:r.id,detailJson:{domain:r.domain,title:r.title,target:r.target,first:r.first,last:r.last,count:r.count},
  }));
  if(data.length)await tx.auditLog.createMany({data,skipDuplicates:true});
}
