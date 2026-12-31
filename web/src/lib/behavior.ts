import {visitHop} from "./visit-hop";
import { comparable,learningGate } from "./baseline-admission";
import {fieldTypes} from "./field-threshold";
import { apiPeers } from "./api-routing";
import { accessId, ambiguousNumber, observedCredentialContext } from "./risk-review";
import { createHash, randomUUID } from "node:crypto";
import { visitQuality } from "./visit-quality";
import type { Observation } from "./unified-overlap";
import type { Prisma } from "@prisma/client";
import prisma from "./prisma";
import { DAY, analyze, downloadResponse, type BehaviorRuleCode } from "./behavior-rules";
import type { IngestEvent, IngestFinding } from "./protocol";
import { isBenignAuthJwtOnlyResponse, isReviewedPrototypeMockPreviewHit } from "./fact-eligibility";

const WINDOW = 300000;
let nextCleanup = 0;

export async function windowReference(db: Prisma.TransactionClient, endpointId: string | string[], end: Date,agent="") {
  const ids=typeof endpointId==="string"?[endpointId]:endpointId;
  const [r]=await db.$queryRaw<{median:number;samples:number}[]>`
    WITH buckets AS (
      SELECT date_bin('5 minutes',v."occurredAt",timestamp '2000-01-01') slot,count(*) n
      FROM "ApiVisit" v WHERE v."endpointId"=ANY(${ids}::text[]) AND (${agent}='' OR v."agentId"=${agent})
        AND v."occurredAt">=${new Date(+end-30*DAY)} AND v."occurredAt"<${end} AND ${comparable}
        AND ${learningGate("api",ids[0],+end)} GROUP BY 1
    ) SELECT percentile_cont(0.5) WITHIN GROUP(ORDER BY n) AS median,
      count(DISTINCT (slot+interval '8 hours')::date)::int samples FROM buckets HAVING count(*)>=6`;
  return r?.samples>=3?{...r,days:30}:null;
}

type Stats = { comparable:number; requests: number; actor: number; ip: number; anonymous: number; dormant: boolean };
type Unified = { tx:Prisma.TransactionClient; source:string; match:Observation|null; backend?:{proxyRouteId:string;backendPath:string;backendPort:number} };

type Context = {
  unified?: Unified;
  saved?:(id:string)=>void;
  endpointId: string; agentId: string; event: IngestEvent; findings: IngestFinding[];
  path: string; host: string; anonymous: boolean; now: number; enabled: (code: BehaviorRuleCode) => boolean;
};

export async function recordVisit({ endpointId, agentId, event, findings, path, host, anonymous, now, enabled, unified, saved }: Context) {
  const end = new Date(event.occurredAt);
  const fingerprint = event.trafficFingerprint ?? (unified ? randomUUID().replaceAll("-","") : undefined);
  if (!fingerprint || +end < now - 31 * DAY || +end > now + 60000) return [];
  if (now >= nextCleanup) {
    await (unified?.tx ?? prisma).apiVisit.deleteMany({ where: { occurredAt: { lt: new Date(now - 31 * DAY) } } });
    nextCleanup = now + 3600000;
  }
  const start = new Date(+end - WINDOW);
  const minute = new Date(+end - 60000);
  const quality=visitQuality(event,agentId,!!unified && unified.source!=="network");
  const {ip}=quality;
  const actor = quality.sourceBasis==="proxy" && anonymous ? ip : event.actorHash && /^act_[a-f0-9]{20}$/.test(event.actorHash) ? event.actorHash : ip;
  const high = findings.filter(f => f.direction === "response_body" && ["L3", "L4"].includes(f.level) &&
    !ambiguousNumber(f.jsonPath,f.dataType));
  const eligible = high.some(f=>!accessId(f.dataType)) && event.statusCode >= 200 && event.statusCode < 300 && high.length &&
    !(isBenignAuthJwtOnlyResponse(path, high.map(f => f.dataType)) && observedCredentialContext(event,path,high,findings)) &&
    !isReviewedPrototypeMockPreviewHit({ host, method: event.method, pathTemplate: path,
      responseSnippet: event.ephemeralRaw?.responseSnippet || event.maskedResponseSnippet,
      responseDataTypes: findings.filter(f => f.direction === "response_body").map(f => f.dataType) });
  const sensitive = eligible ? high.reduce((sum, f) => sum + f.matchedCount, 0) : 0;
  // Mixed digests from older collectors cannot be mapped back to excluded fields.
  const filtered = event.findings.some(f=>f.direction==="response_body" && ["L3","L4"].includes(f.level) &&
    !high.some(h=>h.jsonPath===f.jsonPath && h.dataType===f.dataType));
  const hashes = sensitive && !filtered ? [...new Set(event.responseValueHashes)] : [];
  const id = unified?.match?.id ?? createHash("sha256").update([agentId, endpointId, event.occurredAt, fingerprint].join(":")).digest("hex");

  const save = async (tx:Prisma.TransactionClient) => {
    // Serialize the duplicate check and alert cooldown for each endpoint across workers.
    const [ep] = await tx.$queryRaw<{ category:string|null; firstVisitAt: Date | null; lastVisitAt: Date | null }[]>`
      SELECT "firstVisitAt", "lastVisitAt", (SELECT category FROM "TrafficOverride"
        WHERE "agentId"=${agentId} AND "endpointId"=${endpointId} AND "clientType"=${quality.clientType}) AS category
      FROM "ApiEndpoint" WHERE id = ${endpointId} FOR UPDATE`;
    if (ep.category) quality.trafficClass=ep.category;
    const duplicate = !unified && await tx.apiVisit.findFirst({ where: { endpointId, fingerprint,
      occurredAt: { gte: new Date(+end - 3), lte: new Date(+end + 3) } }, select: { id: true } });
    if (duplicate) return [];
    const ids=await apiPeers(tx,endpointId);
    const span=ids.length>1 ? await tx.apiEndpoint.aggregate({where:{id:{in:ids}},_min:{firstVisitAt:true},_max:{lastVisitAt:true}}) : null;
    const first=span?._min.firstVisitAt ?? ep.firstVisitAt;
    const last=span?._max.lastVisitAt ?? ep.lastVisitAt;
    const mature=!!first && +end- +first>=7*DAY;
    const resumed = unified?.match?.endpointId === endpointId ? unified.match.resumed
      : !!last && +end - +last >= 14 * DAY;
    await tx.apiEndpoint.update({ where: { id: endpointId }, data: {
      firstVisitAt: ep.firstVisitAt && ep.firstVisitAt < end ? undefined : end,
      lastVisitAt: ep.lastVisitAt && ep.lastVisitAt > end ? undefined : end,
    } });
    const download=quality.identitySeen===true && !anonymous && event.responseBytes>0 &&
      !["health","internal","scheduled"].includes(quality.predicted) &&
      downloadResponse(event.method,event.statusCode,path,event.responseContentType??"");
    const values = {
      ...unified?.backend,
      hops:unified?visitHop(event,unified.source):undefined,
      download,
      passwordCheck:unified?.source==="network" && event.hasPacket ? event.passwordCheck : undefined,
      occurredAt: end, fingerprint, actor, ...quality,
      learningIssue: event.securitySignals?.length || event.traversalAudit?.length ? "signal"
        : filtered || event.findings.length && !sensitive ? "finding" : "clear",
      learnable: !download && !!ip && event.findings.length===0 && !filtered && !event.responseValuesIncomplete && (!sensitive || hashes.length>0) &&
        !event.securitySignals?.length && !event.traversalAudit?.length && event.statusCode>=200 && event.statusCode<400 &&
        quality.trafficClass==="user" && quality.classConfidence!=="low" && !!quality.uaSeen && !resumed,
      httpStatus: event.statusCode, bytes: event.responseBytes,
      sensitive, sensitiveTypes:sensitive ? fieldTypes.filter(t=>high.some(f=>f.dataType===t)) : [],
      hashes, incomplete: !!event.responseValuesIncomplete || (sensitive > 0 && !hashes.length),
      anonymous: anonymous && sensitive > 0, resumed,
    };
    if (unified?.match) {
      const {ip,peerIp,sourceBasis}=unified.match;
      await tx.apiVisit.update({where:{id},data:{...values,...(!quality.ip&&ip&&{ip,peerIp,sourceBasis}),endpointId,observedBy:{push:unified.source}}});
    } else {
      await tx.apiVisit.create({data:{id, endpointId, agentId, ...values, alerts:[],
        ...(unified ? {observedBy:[unified.source]} : {})}});
    }
    saved?.(id);
    const checkVolume = mature && (enabled("BEHAVIOR_SURGE") || enabled("BEHAVIOR_ANON"));
    const checkDistinct = enabled("BEHAVIOR_DISTINCT") && actor && hashes.length;
    const checkPages = enabled("BEHAVIOR_PAGED") && !anonymous && event.authType !== "none" &&
      actor?.startsWith("act_") && !values.incomplete && hashes.length > 0 && hashes.length <= 10;
    const checkDownload=download && enabled("BEHAVIOR_DOWNLOAD");
    if (!checkDownload && !checkVolume && !checkDistinct && !checkPages && !(mature && (enabled("BEHAVIOR_RATE") || enabled("BEHAVIOR_DORMANT")))) return [];
    const [stats] = await tx.$queryRaw<Stats[]>`
      SELECT count(*)::int AS requests, count(*) FILTER (WHERE "agentId"=${agentId} AND ${comparable})::int AS comparable, count(*) FILTER (WHERE "agentId"=${agentId} AND anonymous AND ${comparable})::int AS anonymous,
        count(*) FILTER (WHERE actor = ${actor} AND "occurredAt" > ${minute})::int AS actor,
        count(*) FILTER (WHERE ip = ${ip} AND "occurredAt" > ${minute})::int AS ip,
        bool_or(resumed) AS dormant
      FROM "ApiVisit" v WHERE "endpointId" = ANY(${ids}::text[]) AND "occurredAt" > ${start} AND "occurredAt" <= ${end}`;
    const totals = (checkDistinct || checkPages) && actor ? (await tx.$queryRaw<{n:number;pages:number;pagedValues:number}[]>`
      SELECT count(DISTINCT h)::int AS n,
        count(DISTINCT v.hashes) FILTER (WHERE small)::int AS pages,
        count(DISTINCT h) FILTER (WHERE small)::int AS "pagedValues"
      FROM "ApiVisit" v, unnest(v.hashes) h,
        LATERAL (SELECT ${!!checkPages} AND NOT v.anonymous AND NOT v.incomplete AND v."httpStatus" BETWEEN 200 AND 299
          AND cardinality(v.hashes) BETWEEN 1 AND 10 AS small) batch
      WHERE "endpointId" = ANY(${ids}::text[]) AND actor = ${actor} AND "agentId" = ${agentId}
      AND "occurredAt" > ${start} AND "occurredAt" <= ${end}`)[0] : null;
    const downloads=checkDownload ? (await tx.$queryRaw<{downloads:number;downloadBytes:number}[]>`
      SELECT count(*)::int AS downloads, sum(bytes)::float8 AS "downloadBytes" FROM "ApiVisit"
      WHERE "endpointId"=ANY(${ids}::text[]) AND "agentId"=${agentId} AND actor=${actor}
        AND download AND "occurredAt">${start} AND "occurredAt"<=${end}`)[0] : undefined;
    const ref = checkVolume && stats.comparable > 100 ? await windowReference(tx, ids, end,agentId) : null;
    const candidates = analyze({ ...stats, ...downloads, distinct:totals?.n??0, mature, ...(checkPages && totals && {pages:totals.pages,pagedValues:totals.pagedValues}) }, ref).filter(x => enabled(x.code));
    if (!candidates.length) return [];
    const recent = await tx.apiVisit.findMany({ where: { endpointId:{in:ids}, occurredAt: { gt: start, lte: end },
      alerts: { not: [] } }, select: { alerts: true, occurredAt: true, actor: true, ip: true } });
    const alerts = candidates.filter(({ code }) => !recent.some(v => {
      if (code === "BEHAVIOR_RATE" && (v.occurredAt <= minute || (stats.actor >= stats.ip ? v.actor !== actor : v.ip !== ip))) return false;
      if ((code === "BEHAVIOR_DISTINCT" || code === "BEHAVIOR_PAGED" || code === "BEHAVIOR_DOWNLOAD") && v.actor !== actor) return false;
      return (v.alerts as {code:string}[]).some(a => a.code === code || (code === "BEHAVIOR_SURGE" && a.code === "BEHAVIOR_ANON"));
    }));
    if (alerts.length) await tx.apiVisit.update({ where: { id }, data: { alerts,learnable:false } });
    if(candidates.length)await tx.apiVisit.updateMany({where:{endpointId:{in:ids},learnable:true,
      occurredAt:{gt:start,lte:end}},data:{learnable:false}});
    return alerts.map(alert => ({ code: alert.code, affectedRecords: alert.observed, behavior: alert,
      matchedFindings: ["BEHAVIOR_DISTINCT", "BEHAVIOR_ANON", "BEHAVIOR_PAGED"].includes(alert.code) ? high : [] }));
  };
  return unified ? save(unified.tx) : prisma.$transaction(save);
}
