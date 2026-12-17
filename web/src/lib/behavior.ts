import { createHash, randomUUID } from "node:crypto";
import { isIP } from "node:net";
import type { Prisma } from "@prisma/client";
import prisma from "./prisma";
import { DAY, analyze, baseline, type BehaviorRuleCode } from "./behavior-rules";
import type { IngestEvent, IngestFinding } from "./protocol";
import { isBenignAuthJwtOnlyResponse, isReviewedPrototypeMockPreviewHit } from "./fact-eligibility";

const WINDOW = 300000;
let nextCleanup = 0;

export async function windowReference(db: Prisma.TransactionClient, endpointId: string, end: Date) {
  const start = new Date(+end - WINDOW);
  const rows = await db.$queryRaw<{ n: number }[]>`
    SELECT (SELECT count(*)::int FROM "ApiVisit" v WHERE v."endpointId" = ${endpointId}
      AND v."occurredAt" > ${start}::timestamp - d * interval '1 day'
      AND v."occurredAt" <= ${end}::timestamp - d * interval '1 day') AS n
    FROM generate_series(1,30) d ORDER BY d`;
  return baseline(+end, rows.map(x => x.n));
}

type Stats = { requests: number; actor: number; ip: number; anonymous: number; dormant: boolean };
type Observation = { id:string; resumed:boolean };
type Unified = { tx:Prisma.TransactionClient; source:string; match:Observation|null };

// Access logs often have only second precision. Consume one counterpart from another
// channel, preserving repeated identical requests observed by the same source.
export function findOverlap(tx: Prisma.TransactionClient, agentId:string, endpointId:string,
  event:IngestEvent, source:string) {
  const second = Math.floor(Date.parse(event.occurredAt)/1000)*1000;
  return tx.apiVisit.findFirst({
    where: { agentId, endpointId, httpStatus:event.statusCode, bytes:event.responseBytes,
      occurredAt:{gte:new Date(second),lt:new Date(second+1000)},
      observedBy:{isEmpty:false}, NOT:{observedBy:{has:source}} },
    orderBy:[{occurredAt:"asc"},{id:"asc"}],select:{id:true,resumed:true},
  });
}

type Context = {
  unified?: Unified;
  endpointId: string; agentId: string; event: IngestEvent; findings: IngestFinding[];
  path: string; host: string; anonymous: boolean; now: number; enabled: (code: BehaviorRuleCode) => boolean;
};

export async function recordVisit({ endpointId, agentId, event, findings, path, host, anonymous, now, enabled, unified }: Context) {
  const end = new Date(event.occurredAt);
  const fingerprint = event.trafficFingerprint ?? (unified ? randomUUID().replaceAll("-","") : undefined);
  if (!fingerprint || +end < now - 31 * DAY || +end > now + 60000) return [];
  if (now >= nextCleanup) {
    await (unified?.tx ?? prisma).apiVisit.deleteMany({ where: { occurredAt: { lt: new Date(now - 31 * DAY) } } });
    nextCleanup = now + 3600000;
  }
  const start = new Date(+end - WINDOW);
  const minute = new Date(+end - 60000);
  const ip = event.sourceIp && isIP(event.sourceIp) ? event.sourceIp : null;
  const actor = event.actorHash && /^act_[a-f0-9]{20}$/.test(event.actorHash) ? event.actorHash : ip;
  const high = findings.filter(f => f.direction === "response_body" && ["L3", "L4"].includes(f.level));
  const eligible = event.statusCode >= 200 && event.statusCode < 300 && high.length &&
    !isBenignAuthJwtOnlyResponse(path, high.map(f => f.dataType)) &&
    !isReviewedPrototypeMockPreviewHit({ host, method: event.method, pathTemplate: path,
      responseSnippet: event.ephemeralRaw?.responseSnippet || event.maskedResponseSnippet,
      responseDataTypes: findings.filter(f => f.direction === "response_body").map(f => f.dataType) });
  const sensitive = eligible ? high.reduce((sum, f) => sum + f.matchedCount, 0) : 0;
  const hashes = sensitive ? [...new Set(event.responseValueHashes)] : [];
  const id = unified?.match?.id ?? createHash("sha256").update([agentId, endpointId, event.occurredAt, fingerprint].join(":")).digest("hex");

  const save = async (tx:Prisma.TransactionClient) => {
    if (unified?.match && unified.source!=="network") {
      await tx.apiVisit.update({where:{id},data:{observedBy:{push:unified.source}}});
      return [];
    }
    // Serialize the duplicate check and alert cooldown for each endpoint across workers.
    const [ep] = await tx.$queryRaw<{ firstVisitAt: Date | null; lastVisitAt: Date | null }[]>`
      SELECT "firstVisitAt", "lastVisitAt" FROM "ApiEndpoint" WHERE id = ${endpointId} FOR UPDATE`;
    const duplicate = !unified && await tx.apiVisit.findFirst({ where: { endpointId, fingerprint,
      occurredAt: { gte: new Date(+end - 3), lte: new Date(+end + 3) } }, select: { id: true } });
    if (duplicate) return [];
    const mature = !!ep.firstVisitAt && +end - +ep.firstVisitAt >= 7 * DAY;
    const resumed = unified?.match?.resumed ?? (!!ep.lastVisitAt && +end - +ep.lastVisitAt >= 14 * DAY);
    await tx.apiEndpoint.update({ where: { id: endpointId }, data: {
      firstVisitAt: ep.firstVisitAt && ep.firstVisitAt < end ? undefined : end,
      lastVisitAt: ep.lastVisitAt && ep.lastVisitAt > end ? undefined : end,
    } });
    const values = {
      occurredAt: end, fingerprint, actor, ip, httpStatus: event.statusCode, bytes: event.responseBytes,
      sensitive, hashes, incomplete: !!event.responseValuesIncomplete || (sensitive > 0 && !hashes.length),
      anonymous: anonymous && sensitive > 0, resumed,
    };
    if (unified?.match) {
      await tx.apiVisit.update({where:{id},data:{...values,observedBy:{push:unified.source}}});
    } else {
      await tx.apiVisit.create({data:{id, endpointId, agentId, ...values, alerts:[],
        ...(unified ? {observedBy:[unified.source]} : {})}});
    }
    const checkVolume = mature && (enabled("BEHAVIOR_SURGE") || enabled("BEHAVIOR_ANON"));
    const checkDistinct = enabled("BEHAVIOR_DISTINCT") && actor && hashes.length;
    if (!checkVolume && !checkDistinct && !(mature && (enabled("BEHAVIOR_RATE") || enabled("BEHAVIOR_DORMANT")))) return [];
    const [stats] = await tx.$queryRaw<Stats[]>`
      SELECT count(*)::int AS requests, count(*) FILTER (WHERE anonymous)::int AS anonymous,
        count(*) FILTER (WHERE actor = ${actor} AND "occurredAt" > ${minute})::int AS actor,
        count(*) FILTER (WHERE ip = ${ip} AND "occurredAt" > ${minute})::int AS ip,
        bool_or(resumed) AS dormant
      FROM "ApiVisit" WHERE "endpointId" = ${endpointId} AND "occurredAt" > ${start} AND "occurredAt" <= ${end}`;
    const distinct = checkDistinct && actor ? (await tx.$queryRaw<{n:number}[]>`
      SELECT count(DISTINCT h)::int AS n FROM "ApiVisit" v, unnest(v.hashes) h
      WHERE "endpointId" = ${endpointId} AND actor = ${actor} AND "agentId" = ${agentId}
      AND "occurredAt" > ${start} AND "occurredAt" <= ${end}`)[0].n : 0;
    const ref = checkVolume && stats.requests > 100 ? await windowReference(tx, endpointId, end) : null;
    const candidates = analyze({ ...stats, distinct, mature }, ref).filter(x => enabled(x.code));
    if (!candidates.length) return [];
    const recent = await tx.apiVisit.findMany({ where: { endpointId, occurredAt: { gt: start, lte: end },
      alerts: { not: [] } }, select: { alerts: true, occurredAt: true, actor: true, ip: true } });
    const alerts = candidates.filter(({ code }) => !recent.some(v => {
      if (code === "BEHAVIOR_RATE" && (v.occurredAt <= minute || (stats.actor >= stats.ip ? v.actor !== actor : v.ip !== ip))) return false;
      if (code === "BEHAVIOR_DISTINCT" && v.actor !== actor) return false;
      return (v.alerts as {code:string}[]).some(a => a.code === code || (code === "BEHAVIOR_SURGE" && a.code === "BEHAVIOR_ANON"));
    }));
    if (alerts.length) await tx.apiVisit.update({ where: { id }, data: { alerts } });
    return alerts.map(alert => ({ code: alert.code, affectedRecords: alert.observed, behavior: alert,
      matchedFindings: ["BEHAVIOR_DISTINCT", "BEHAVIOR_ANON"].includes(alert.code) ? high : [] }));
  };
  return unified ? save(unified.tx) : prisma.$transaction(save);
}
