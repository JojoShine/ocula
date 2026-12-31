import type {ExternalAlert,Prisma} from "@prisma/client";
import {AlertError,crowdSources,digest,probeRelayHops} from "./external-alerts";
import {probeRule} from "./alert-providers";

type Tx=Prisma.TransactionClient;
type Input=Pick<ExternalAlert,"id"|"provider"|"ruleKey"|"observedAt"|"host"|"path"|"method"|"port"|"httpStatus">;
const hour=3600000;
const rule={provider:"crowdsec",ruleKey:probeRule};

export async function prepareProbes<T extends Input>(tx:Tx,rows:T[]){
  const probes=rows.filter(r=>r.provider===rule.provider&&r.ruleKey===rule.ruleKey);
  const sources=await crowdSources(tx,probes);
  return rows.map(row=>{
    if(row.provider!==rule.provider||row.ruleKey!==rule.ruleKey)return row;
    const source=sources.get(row.id);
    // An unknown source gets its own group. The address remains subject to visit retention.
    const probeKey=digest(JSON.stringify([probeRule,row.host,source?[source.relay?"relay":source.sourceBasis,source.sourceIp]:row.id]));
    return {...row,probeKey,probeVisitId:source?.visitId??null,status:"observing",probeSignal:0};
  });
}

export async function setProbeMute(tx:Tx,id:string,hours:0|1|24|168){
  const row=await tx.externalAlert.findFirst({where:{id,...rule}});
  if(!row)throw new AlertError("找不到可静默的探测分组",409);
  const [current]=await prepareProbes(tx,[row]);
  const key=row.probeKey??current.probeKey;
  if(!key)throw new AlertError("找不到可静默的探测分组",409);
  if(!hours){
    await tx.probeMute.deleteMany({where:{key}});
    return {key,until:null};
  }
  if(!row.host||!current.probeVisitId||current.probeKey!==key)throw new AlertError("来源已无法核实，请刷新",409);
  if(!row.probeKey)await tx.externalAlert.update({where:{id},data:{probeKey:key,probeVisitId:current.probeVisitId}});
  const until=new Date(Date.now()+hours*hour);
  await tx.probeMute.upsert({where:{key},create:{key,until},update:{until}});
  return {key,until};
}

// Promote only on evidence from the same observed source, attribution basis and host.
// Values follow probeReasons in priority order. Never downgrade an unresolved warning.
export async function reviewProbes(tx:Tx,at:Date){
  const cutoff=new Date(+at-24*hour);
  await tx.probeMute.deleteMany({where:{until:{lte:at}}});
  const legacy=await tx.externalAlert.findMany({where:{...rule,status:{in:["pending","observing"]},probeKey:null},take:200});
  if(legacy.length){
    for(const row of await prepareProbes(tx,legacy)){
      if("probeKey" in row)await tx.externalAlert.update({where:{id:row.id},data:{probeKey:row.probeKey,
        probeVisitId:row.probeVisitId,status:"observing",probeSignal:0}});
    }
  }
  if(!await tx.externalAlert.findFirst({where:{...rule,status:{in:["observing","pending"]}},select:{id:true}}))return;
  await tx.$executeRaw`
    WITH recent AS MATERIALIZED (
      SELECT a.id,a."probeKey",a."probeSignal",a."receivedAt",a.status,a.host,
        v.ip,v."sourceBasis",v."occurredAt" AS t,v."endpointId",v."httpStatus",
        v."sourceBasis"='peer' AND (v."agentId"||'@'||v.ip)=ANY(${[...probeRelayHops()]}::text[]) AS relay
      FROM "ExternalAlert" a
      LEFT JOIN "ApiVisit" v ON v.id=a."probeVisitId" AND v."occurredAt"=a."observedAt"
      JOIN "Asset" h ON h.host=a.host AND NOT h."inventoryExcluded" AND h.status<>'ignored'
      WHERE a.provider='crowdsec' AND a."ruleKey"=${probeRule} AND a."probeKey" IS NOT NULL
        AND a.status IN ('pending','observing') AND a."receivedAt">=${cutoff}
    ), evidence AS (
      SELECT r.*,CASE
        WHEN r.ip IS NULL OR r."probeSignal"=5 THEN 0
        WHEN r.t<${new Date(+at-hour/2)} AND r."receivedAt"<${new Date(+at-hour/2)} THEN 0
        WHEN EXISTS(SELECT 1 FROM "AttackObservation" x JOIN "Asset" h ON h.id=x."assetId"
          WHERE h.host=r.host AND x."sourceIp"=r.ip AND x."sourceBasis"=r."sourceBasis" AND x.outcome='impact'
            AND x."occurredAt" BETWEEN r.t AND LEAST(${at}::timestamp,r.t+interval '15 minutes')) THEN 5
        ELSE COALESCE((SELECT max(CASE
            WHEN v.sensitive>0 AND v.anonymous AND v."httpStatus" BETWEEN 200 AND 299 THEN 4
            WHEN EXISTS(SELECT 1 FROM "FactEvidence" f JOIN "RiskFact" rf ON rf.id=f."factId"
              JOIN "RiskRule" rr ON rr.id=rf."ruleId"
              WHERE f."visitId"=v.id AND rr.code='LOGIN_BRUTE_FORCE_BURST' AND rf."excludedAt" IS NULL
                 AND rf.status IN ('open','confirmed')) THEN 3
            WHEN r."httpStatus" IN (400,403,404) AND v."endpointId"=r."endpointId"
              AND v."occurredAt">r.t AND NOT v.incomplete AND v."identitySeen" IS FALSE AND v."httpStatus" BETWEEN 200 AND 299 AND v.bytes>0 THEN 2 ELSE 0 END)
          FROM "ApiVisit" v JOIN "ApiEndpoint" e ON e.id=v."endpointId" JOIN "Asset" h ON h.id=e."assetId"
          WHERE h.host=r.host AND v.ip=r.ip AND v."sourceBasis"=r."sourceBasis"
            AND v."occurredAt" BETWEEN r.t AND LEAST(${at}::timestamp,r.t+interval '15 minutes')
            AND (v.sensitive>0 OR (v."endpointId"=r."endpointId" AND v."identitySeen" IS FALSE)
              OR e."normalizedPath" ~* '(login|signin|sign-in|auth|oauth|token)')),0)
        END AS score FROM recent r
    ), ranked AS (
      -- Existing groups may mix collectors. A relay must neither contribute
      -- to another client's count nor inherit its frequency promotion.
      SELECT e.id, e."probeKey", e.score, e.relay,
        count(*) FILTER (WHERE e."receivedAt">=${new Date(+at-hour)}) OVER w AS hourly,
        count(*) OVER w AS daily
      FROM evidence e WINDOW w AS (PARTITION BY e."probeKey",e.relay)
    ), decisions AS (
      SELECT r.id, greatest(r.score,CASE WHEN NOT r.relay AND m.key IS NULL AND (r.hourly>=3 OR r.daily>=5) THEN 1 ELSE 0 END) AS score
      FROM ranked r LEFT JOIN "ProbeMute" m ON m.key=r."probeKey" AND m.until>${at}
    )
    UPDATE "ExternalAlert" a SET "probeSignal"=d.score,status='pending'
    FROM decisions d WHERE a.id=d.id AND d.score>coalesce(a."probeSignal",0) AND a.status IN ('observing','pending')`;
  await tx.externalAlert.updateMany({where:{...rule,status:"observing",receivedAt:{lt:cutoff}},data:{status:"archived"}});
}
