import { Prisma } from "@prisma/client";
import { calendar,day,localDay } from "./baseline-rules";

// The rolling detectors keep their own units (e.g. distinct values per half hour),
// but only use time slots admitted by the five-minute baseline.
export function learningGate(kind:"api"|"actor"|"network",logicalId?:string,now?:number){
  const network=kind==="network";
  const agent=network?Prisma.sql`e."agentId"`:Prisma.sql`v."agentId"`;
  const time=network?Prisma.sql`e.at`:Prisma.sql`v."occurredAt"`;
  const subject=network?Prisma.sql`e.subject`:kind==="actor"?Prisma.sql`v.actor`:Prisma.sql`${logicalId}`;
  let period=Prisma.empty;
  if(now!==undefined){
    const dates=Array.from({length:30},(_,i)=>now-(i+1)*day).filter(t=>calendar(t)===calendar(now)).map(localDay);
    const hour=new Date(now+28800000).getUTCHours();
    const band=(h:Prisma.Sql)=>Prisma.sql`CASE WHEN
      mod(${h}-(bo.control->>'start')::int+24,24)<mod((bo.control->>'end')::int-(bo.control->>'start')::int+24,24)
      THEN 1 WHEN ${h}<6 OR ${h}>=22 THEN 2 ELSE 3 END`;
    const old=Prisma.sql`extract(hour from bs.at+interval '8 hours')::int`;
    period=Prisma.sql`AND to_char(bs.at+interval '8 hours','YYYYMMDD')<>${localDay(now)}
      AND (CASE WHEN bo.control->>'mode'='activity' AND (bo.control->>'from')::bigint<=${now}
          AND (bo.control->>'until')::bigint>${now}
        THEN starts_with(bs.period,'活动 · '||(bo.control->>'name')||' · ') AND extract(epoch from bs.at)*1000>=(bo.control->>'from')::bigint
        ELSE bs.period NOT LIKE '活动%' AND to_char(bs.at+interval '8 hours','YYYYMMDD')=ANY(${dates}::text[]) END)
      AND (CASE WHEN bo.control ? 'start' THEN (${band(old)})=(${band(Prisma.sql`${hour}::int`)}) ELSE ${old}=${hour} END)`;
  }
  return Prisma.sql`EXISTS (SELECT FROM "BaselineObject" bo JOIN "BaselineSample" bs ON bs."objectId"=bo.id
    WHERE bo.kind=${kind} AND bo."agentId"=${agent} AND bo.subject=${subject}
      AND ${network?Prisma.sql`true`:Prisma.sql`bo.cohort='user'`}
      AND bs.at=date_bin('5 minutes',${time},timestamp '2000-01-01')
      AND bs.decision IN ('ready','normal')
      AND NOT EXISTS (SELECT FROM "BaselineRecheck" q WHERE q.at=bs.at AND q."agentId"=bo."agentId" AND q.scope=${network?"network":"api"})
      AND (NOT bo.control ? 'since' OR (bo.control->>'since')::bigint<=extract(epoch from bs.at)*1000)
      AND (NOT bo.control ? 'frozen' OR (bo.control->>'frozen')::bigint>=extract(epoch from bs.at)*1000+300000)
      ${period})`;
}

export const comparable=Prisma.sql`v."trafficClass"='user' AND v."classReason"<>''
  AND (v."classConfidence"<>'low' OR v."identitySeen" AND v."clientType" IN ('app','mini')
    OR EXISTS(SELECT FROM "TrafficOverride" o WHERE o."agentId"=v."agentId" AND o."endpointId"=v."endpointId"
      AND o."clientType"=v."clientType" AND o.category='user'))
  AND v."uaSeen" AND v.ip IS NOT NULL AND v."sourceBasis" IN ('peer','proxy') AND NOT v.download AND NOT v.resumed AND NOT v.incomplete
  AND v."httpStatus" BETWEEN 200 AND 399`;
