import {getVaultTtlDays,storePersistentRawEvidence} from "./ephemeral-vault";
import type {Capture} from "./external-capture";
import { guidance, platformLevel, UTF8_WATCH, utf8Guide } from "./external-guidance";
import { Prisma, type ExternalAlert } from "@prisma/client";
import { reviewProbes } from "./probe-policy";
import { record } from "./incident-notifications";
import { ACTIVE_FACT_STATUSES } from "./governance";
import {resourceLabels} from "./endpoint-kind";
import {reviewGatewayBatches} from "./gateway-batches";
import { gatewayRule, isGateway, feedNames, providers, probeReasons, probeRule } from "./alert-providers";
import { AlertError, digest, externalRuleCode as ruleCode } from "./external-alerts";
import { PrismaIngestStore, pruneFactEvidences } from "./ingest";

type Tx=Prisma.TransactionClient;
type Target=Pick<ExternalAlert,"probeKey"|"provider"|"ruleKey"|"host"|"port"|"method"|"path">;
const levels=["low","medium","high","critical"];
const sourceLabel:Record<string,string>={critical:"严重",high:"高危",medium:"中危",low:"低危",info:"信息"};

const groupKey=({provider,ruleKey,host,method,path,port,probeKey}:Target)=>probeKey??digest(JSON.stringify([provider,ruleKey,host,method,path,port]));

// Group only by known target metadata. One missing port must never select an arbitrary listener.
export async function pendingGroups(tx:Tx, forMerge=false, target?:Target, status:"pending"|"observing"="pending") {
  const filter=target?Prisma.sql`AND provider=${target.provider} AND "ruleKey"=${target.ruleKey}
    AND "probeKey" IS NOT DISTINCT FROM ${target.probeKey} AND host IS NOT DISTINCT FROM ${target.host} AND port IS NOT DISTINCT FROM ${target.port}::int
    AND method IS NOT DISTINCT FROM ${target.method} AND path IS NOT DISTINCT FROM ${target.path}`:Prisma.empty;
  const rows=await tx.$queryRaw<(Target & {id:string;hits:number;resourceKind:keyof typeof resourceLabels|null;latestContext:string|null;rank:number;probeSignal:number|null;mutedUntil:Date|null;first:Date;last:Date;matches:number;endpointId:string|null})[]>`
    WITH pending AS (
      SELECT provider,"ruleKey",host,port,method,path,"probeKey",max("probeSignal") AS "probeSignal",min(id) AS id,count(*)::int AS hits,
        (array_agg("matchContext" ORDER BY "observedAt" DESC,id) FILTER (WHERE (provider='sigma' AND "ruleKey"=${gatewayRule}) OR (provider='crowdsec' AND "ruleKey"=${probeRule})))[1] AS "latestContext",
        min("receivedAt") AS first,max("receivedAt") AS last,
        max(CASE level WHEN 'critical' THEN 3 WHEN 'high' THEN 2 WHEN 'medium' THEN 1 WHEN 'low' THEN 0 WHEN 'info' THEN -1 ELSE -2 END) AS rank
      FROM "ExternalAlert" WHERE status=${status} ${filter}
        AND (provider<>'crowdsec' OR "ruleKey"<>${probeRule} OR "probeKey" IS NOT NULL)
      GROUP BY provider,"ruleKey",host,port,method,path,"probeKey"
    )
    SELECT p.*,m.matches,m."resourceKind",m."endpointId",silence.until AS "mutedUntil" FROM pending p
      LEFT JOIN "ProbeMute" silence ON silence.key=p."probeKey" AND silence.until>now()
      LEFT JOIN "Asset" a ON a.host=p.host
      CROSS JOIN LATERAL (
        SELECT count(*)::int AS matches, min(e."resourceKind") AS "resourceKind", CASE WHEN count(*)=1 THEN min(e.id) END AS "endpointId"
        FROM "ApiEndpoint" e WHERE p."probeKey" IS NULL AND e."assetId"=a.id AND e.method=p.method AND e."normalizedPath"=p.path
          AND (e."resourceKind"='api' OR (p.provider='sigma' AND p."ruleKey"=${gatewayRule})) AND (p.port IS NULL OR e."observedPort"=p.port)
      ) m
      WHERE a.id IS NULL OR (NOT a."inventoryExcluded" AND a.status<>'ignored')
      ORDER BY p.rank DESC,p.last DESC,p.id`;
  if (!rows.length) return [];
  const rules=await tx.riskRule.findMany({
    where:{code:{in:[...new Set(rows.map(ruleCode))]}},
    select:{code:true,enabled:true,category:true,riskFacts:{
      where:{endpointId:{in:[...new Set(rows.flatMap(r=>r.endpointId?[r.endpointId]:[]))]}},
      select:{endpointId:true,status:true,excludedAt:true},
    }},
  });
  const byCode=new Map(rules.map(r=>[r.code,{...r,facts:new Map(r.riskFacts.map(f=>[f.endpointId,f]))}]));
  return rows.filter(r=>{
    const rule=byCode.get(ruleCode(r));
    if(!rule)return true;
    if(!rule.enabled||rule.category!=="external_alert")return false;
    if(isGateway(r))return true;
    const prior=r.endpointId&&rule.facts.get(r.endpointId);
    // Keep later evidence in the feed without re-queuing decisions or double-counting active facts.
    return !prior||(!prior.excludedAt&&(prior.status==="observing"||(forMerge&&ACTIVE_FACT_STATUSES.includes(prior.status))));
  }).map(r=>{
    const {provider,ruleKey,host,method,path}=r;
    const key=groupKey(r);
    const score=r.probeSignal??0;
    const reason=isGateway(r)?(r.matches>1?"多个端口，待核对目标":!r.endpointId?"未唯一匹配资源":
      path?.includes("{redacted}")?"已关联脱敏路径，无法区分具体资源":"已关联"+(r.resourceKind&&resourceLabels[r.resourceKind]||"资源")):
      r.probeKey?(score?probeReasons[score]:r.hits>1?"24 小时内重复探测，继续关注":"单次探测，保留观察"):
      provider==="crowdsec"&&host&&!path?"站点级行为，未指定单一接口":!host||!method||!path?"缺少完整接口信息":r.matches>1?"匹配多个端口":!r.matches?"没有匹配接口":"唯一匹配，等待自动关联";
    const sourceLevel=levels[r.rank]??(r.rank===-1?"info":"unknown");
    const severity=score>=3?"high":score?"medium":platformLevel(provider,ruleKey,sourceLevel);
    return {...r,key,reason,sourceLevel,severity,rank:levels.indexOf(severity)};
  }).sort((a,b)=>b.rank-a.rank||+b.last- +a.last||a.id.localeCompare(b.id));
}

export function externalSignal(g:Awaited<ReturnType<typeof pendingGroups>>[number]){
  const provider=providers.find(p=>p===g.provider);
  const target=[g.method,g.host,g.port&&"端口 "+g.port,g.path].filter(Boolean).join(" ");
  const info=guidance(g.provider,g.ruleKey);
  if(isGateway(g))return {severity:g.severity,title:info.title,
    detail:[g.reason,g.hits+" 条告警",g.latestContext&&"最近批次 · "+g.latestContext,!g.endpointId&&target].filter(Boolean).join(" · ")};
  return {severity:g.severity,title:info.title+" · "+(provider?feedNames[provider]:g.provider)+" · "+g.ruleKey,
    detail:info.signal+" "+g.reason+" · "+g.hits+" 条告警 · "+(target||"目标未知")+"。请核对接口或回查原系统。"};
}

export async function dismissExternal(tx:Tx,id:string,actor:string){
  // Serialize against the scheduler so an older snapshot cannot recreate the dismissed group.
  const [lock]=await tx.$queryRaw<{acquired:boolean}[]>`SELECT pg_try_advisory_xact_lock(1868786796, 2) AS acquired`;
  if(!lock.acquired)throw new AlertError("事件正在同步，请稍后重试",409);
  const [alert]=await tx.externalAlert.updateManyAndReturn({where:{id,status:{in:["pending","observing"]}},data:{status:"dismissed"},
    select:{probeKey:true,provider:true,ruleKey:true,host:true,method:true,path:true,port:true}});
  if(!alert)throw new AlertError("告警状态已变化，请刷新重试",409);
  const sourceId=groupKey(alert);
  const signal=await tx.incidentSignal.findFirst({where:{kind:{in:["external","gateway"]},sourceId,endedAt:null},
    include:{incident:{include:{signals:{select:{kind:true,endedAt:true,id:true}}}}}});
  const [group]=await pendingGroups(tx,true,alert);
  const remaining=group?.hits??await tx.externalAlert.count({where:{...alert,status:"pending"}});
  if(!signal)return {remaining,outcome:"unassigned"};
  if(remaining){
    if(group)await tx.incidentSignal.update({where:{id:signal.id},data:externalSignal(group)});
    return {remaining,outcome:"pending"};
  }
  const item=signal.incident,at=new Date();
  await tx.incidentSignal.update({where:{id:signal.id},data:{endedAt:at,uncertain:false}});
  const active=item.signals.some(s=>s.id!==signal.id&&!s.endedAt);
  // One externalDismiss activity per exhausted signal. Never infer dismissal from inactivity alone.
  const close=!active && item.stage!=="closed" && item.signals.every(s=>s.kind==="external"||s.kind==="gateway") &&
    await tx.incidentActivity.count({where:{incidentId:item.id,action:"externalDismiss"}})===item.signals.length-1;
  const reason="第三方告警已全部忽略，事件自动结案，未验证业务恢复";
  await tx.incident.update({where:{id:item.id,revision:item.revision},data:{
    revision:{increment:1},...(!active&&{endedAt:at}),
    ...(close&&{stage:"closed",closedAt:at,dueAt:null,escalatedAt:null,verifiedAt:null,recovery:reason}),
  }});
  const outcome=close?"closed":item.stage==="closed"?"alreadyClosed":active?"otherSignals":"review";
  await record(tx,item,close?"externalClose":"externalDismiss",
    signal.title+" · 本组最后一条待核对告警已忽略。"+(close?reason:active?"其他信号仍在监测中。":"原结案流程保留。"),at,actor);
  return {remaining,outcome,incidentId:item.id};
}

// Keep observation counts and timestamps out of unresolved incidents on the same endpoint.
export async function utf8Rule(tx:Tx,alert:ExternalAlert){
  if(alert.provider!=="crs"||alert.ruleKey!=="941310")throw new AlertError("不支持此规则");
  const code=UTF8_WATCH;
  return tx.riskRule.upsert({where:{code},update:{},create:{
    code,name:feedNames.crs+" · 941310",description:utf8Guide.signal,category:"external_alert",
    mode:"observe",severity:"low",isBuiltin:false,remediation:utf8Guide.check+utf8Guide.action
  }});
}

export async function linkExternal(tx:Tx,alert:ExternalAlert,endpointId:string,actor:string,automatic=false,visitId?:string,capture?:Capture & {watch:boolean}) {
  if(isGateway(alert))throw new AlertError("网关错误归入服务可用性事件，不能转为漏洞",409);
  const endpoint=await tx.apiEndpoint.findFirst({where:{id:endpointId,asset:{inventoryExcluded:false,status:{not:"ignored"}}},include:{asset:true}});
  if(!endpoint)throw new AlertError("关联接口不存在或已被排除",409);
  const provider=providers.find(p=>p===alert.provider);
  if (!provider) throw new AlertError("未知告警来源");
  const guide=guidance(provider,alert.ruleKey);
  const code=ruleCode(alert);
  const name=feedNames[provider]+" · "+alert.ruleKey;
  const base=await tx.riskRule.upsert({where:{code},update:{},create:{
    code,name,description:guide.signal,
    remediation:guide.check+guide.action,
    category:"external_alert",mode:"enforce",severity:"low",isBuiltin:false,
  }});
  const watch=automatic && capture?.watch===true;
  if(watch && (!base.enabled || base.category!=="external_alert"))return null;
  const rule=watch?await utf8Rule(tx,alert):base;
  if(!rule.enabled || rule.category!=="external_alert"){
    if(automatic)return null;
    throw new AlertError("该外部告警规则不可用",409);
  }
  const prior=await tx.riskFact.findUnique({where:{assetId_endpointId_ruleId:{
    assetId:endpoint.assetId,endpointId:endpoint.id,ruleId:rule.id}}});
  if(prior&&(prior.excludedAt||prior.status!=="observing"&&!ACTIVE_FACT_STATUSES.includes(prior.status))){
    if(automatic)return null;
    throw new AlertError("已有处置结论，请先复核原风险",409);
  }
  if(!watch && rule.mode==="observe")await tx.riskRule.update({where:{id:rule.id},data:{mode:"enforce"}});
  const changed=await tx.externalAlert.updateMany({where:{id:alert.id,status:"pending"},data:{status:"linked"}});
  if(!changed.count)throw new AlertError("告警状态已变化，请刷新重试",409);
  const occurredAt=alert.observedAt??alert.receivedAt;
  const {fact}=await new PrismaIngestStore(tx).upsertRiskFact({asset:endpoint.asset,endpoint,method:endpoint.method,
    eventAuthType:"unknown",affectedRecords:1,occurredAt,rule:{...rule,mode:watch?"observe":"enforce"},
    titleOverride:(watch?utf8Guide.title:guide.title)+" · "+name+" ("+endpoint.method+" "+endpoint.normalizedPath+")",
    severityOverride:watch?"low":platformLevel(provider,alert.ruleKey,alert.level)});
  if(!fact)throw new AlertError("该风险已排除",409);
  await tx.riskFact.update({where:{id:fact.id},data:{source:"external",...(prior&&prior.firstSeenAt>occurredAt?{firstSeenAt:occurredAt}:{})}});
  const reason=[name,"来源等级 "+(sourceLabel[alert.level]??"未上报"),alert.observedAt?"事件时间":"接收时间",
    capture?"检测批次与访问 ID 精确匹配":visitId?"时间、目标和状态码唯一匹配访问记录":automatic?"接口唯一匹配":"管理员关联",
    alert.matchContext??"未留存具体命中字段",watch?utf8Guide.signal:"影响待核实"].join(" · ");
  const ttl=Math.min(1,getVaultTtlDays()||1);
  const evidence=await tx.factEvidence.create({data:{factId:fact.id,visitId,occurredAt,authType:"unknown",httpStatus:alert.httpStatus??0,
    agentId:capture?.agentId,matchedCount:1,maskedRequestJson:{
      externalAlert:alert.id,receivedTime:!alert.observedAt,riskReview:{confidence:watch?"watch":"suspected",reason},
      ...(capture&&{businessSnapshot:true,packetSnapshot:true,snapshotExpiresAt:Date.now()+ttl*86400000}),
    }}});
  if(capture)await storePersistentRawEvidence(evidence.id,capture.packet,tx,ttl);
  await pruneFactEvidences(tx,fact.id);
  await tx.externalAlert.update({where:{id:alert.id},data:{factId:fact.id}});
  await tx.auditLog.create({data:{actor,action:automatic?"external.autoLink":"external.link",targetType:"external_alert",
    targetId:alert.id,detailJson:{factId:fact.id,endpointId,visitId,...(watch&&{decision:"utf8_observation"})}}});
  return {factId:fact.id};
}

export async function reconcileAlerts(tx:Tx,at:Date) {
  await reviewProbes(tx,at);
  await reviewGatewayBatches(tx);
  const groups=await pendingGroups(tx,true);
  let budget=50;
  if(!groups.some(g=>g.matches&&!isGateway(g)))return groups;
  // A timestamp can disambiguate ports only if exactly one recorded visit matches the entire tuple.
  const matched=await tx.$queryRaw<{id:string;visitId:string;endpointId:string}[]>`
    SELECT a.id,min(v.id) AS "visitId",min(e.id) AS "endpointId"
    FROM "ExternalAlert" a
    JOIN "Asset" h ON h.host=a.host AND NOT h."inventoryExcluded" AND h.status<>'ignored'
    JOIN "ApiEndpoint" e ON e."assetId"=h.id AND e.method=a.method AND e."normalizedPath"=a.path
      AND (a.port IS NULL OR a.port=e."observedPort")
    JOIN "ApiVisit" v ON v."endpointId"=e.id AND v."occurredAt"=a."observedAt" AND v."httpStatus"=a."httpStatus"
    WHERE a.status='pending' AND a.provider<>'crowdsec' AND NOT (a.provider='sigma' AND a."ruleKey"=${gatewayRule})
    GROUP BY a.id HAVING count(*)=1 AND bool_and(e."resourceKind"='api')
    ORDER BY min(a."receivedAt"),a.id LIMIT 500`;
  const visits=new Map(matched.map(v=>[v.id,v]));
  let changed=false;
  for (const g of groups.sort((a,b)=>+a.first- +b.first)) {
    if (!budget) break;
    if (isGateway(g) || !g.matches || (!g.endpointId&&!visits.size)) continue;
    const {provider,ruleKey,host,port,method,path}=g;
    const rows=await tx.externalAlert.findMany({where:{status:"pending",provider,ruleKey,host,port,method,path,
      ...(!g.endpointId && {id:{in:[...visits.keys()]}})},
      orderBy:[{receivedAt:"asc"},{id:"asc"}],take:budget});
    for (const row of rows) {
      const visit=visits.get(row.id);
      const endpoint=g.endpointId??visit?.endpointId;
      if(!endpoint||visit&&visit.endpointId!==endpoint)continue;
      if(!await linkExternal(tx,row,endpoint,"系统",true,visit?.visitId))continue;
      changed ||= !g.endpointId;
      budget--;
    }
  }
  return (changed?await pendingGroups(tx,true):groups).filter(g=>isGateway(g)||!g.endpointId);
}
