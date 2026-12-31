import {evidenceSources} from "@/lib/review-sources";
import { recheckBaseline, exclusion } from "@/lib/incident-decisions";
import {visitEvidence} from "@/lib/visit-evidence";
import {externalName} from "@/lib/external-guidance";
import { isBulkRule, phoneStatsSchema } from "@/lib/bulk-evidence";
import { evidenceSummaries, historicalPhones } from "@/lib/evidence-summary";
import { missingPacketState } from "@/lib/packet-state";
import { affectsEvidence, changeField, FieldConflict, fieldSelection, matchesField, visibleFields } from "@/lib/field-review";
import { factKnowledge } from "@/lib/knowledge";
import { computePriorityScore } from "@/lib/ingest";
import { factReview, evidenceReview } from "@/lib/risk-review";
import { captureProof, verificationHistory, verificationInput } from "@/lib/fact-verification";
import { NextResponse } from "next/server";
import type { Prisma } from "@prisma/client";
import { z } from "zod";
import prisma from "@/lib/prisma";
import { getBatchPersistentRawEvidenceStatus } from "@/lib/ephemeral-vault";
import {
  jsonError,
  parseJsonBody,
  requireAdminSession, requireReadSession,
  writeAuditLog,
} from "@/lib/api-auth";
import {
  buildBaselineSignatureFromFact,
  computeExpiresAtFromTtlDays,
} from "@/lib/governance";
import { ELIGIBLE_FACT_WHERE, RISK_EVIDENCE_WHERE, isFactEligible } from "@/lib/fact-eligibility";
import { buildPaginationMeta } from "@/lib/pagination";

const PatchFactSchema = z.object({
  verification: verificationInput.optional(),
  status: z
    .enum(["open", "confirmed", "false_positive", "fixed", "accepted", "observing"])
    .optional(),
  assignee: z.string().trim().max(120).nullable().optional(),
  resolutionNote: z.string().trim().max(2000).nullable().optional(),
  correction: fieldSelection.optional(),
  legalAccess: z.boolean().optional(),
  addWhitelist: z.boolean().optional(),
  whitelistScope: z.enum(["global", "asset", "endpoint", "rule"]).optional(),
  whitelistJsonPath: z.string().trim().max(512).nullable().optional(),
  whitelistReason: z.string().trim().max(500).optional(),
  whitelistTtlDays: z.number().positive().max(3650).nullable().optional(),
});

export async function GET(
  req: Request,
  context: { params: Promise<{ id: string }> }
) {
  const auth = await requireReadSession(req);
  if (!auth.ok) return auth.response;

  const { id } = await context.params;
  if (!id) return jsonError("Missing fact id", 400);

  const urlParams = new URL(req.url).searchParams;
  const evidenceId = urlParams.get("evidenceId");
  if (evidenceId !== null) {
    if (!evidenceId || evidenceId.length > 128) return jsonError("无效的证据编号", 400);
    const evidence = await prisma.factEvidence.findFirst({
      where: { ...RISK_EVIDENCE_WHERE, id: evidenceId, factId: id, fact: ELIGIBLE_FACT_WHERE },
      select: { id: true, maskedRequestJson: true, maskedResponseSnippet: true },
    });
    if (!evidence) return jsonError("证据不可用", 404);
    return NextResponse.json({ evidence }, { headers: { "Cache-Control": "no-store" } });
  }

  const pagedEvidences = urlParams.has("evidencePage");
  const rawEvPage = Number(urlParams.get("evidencePage") ?? "1");
  const rawEvSize = Number(urlParams.get("evidencePageSize") ?? "8");
  const evPage = Number.isFinite(rawEvPage) && rawEvPage >= 1 ? Math.trunc(rawEvPage) : 1;
  const evPageSize = Number.isFinite(rawEvSize) && rawEvSize >= 1 ? Math.min(50, Math.trunc(rawEvSize)) : 8;

  const fact = await prisma.riskFact.findUnique({
    where: { id },
    include: {
      asset: true,
      endpoint: {
        include: {
          sensitiveFields: {
            orderBy: [{ level: "desc" }, { hitCount: "desc" }],
          },
        },
      },
      rule: true,
      evidences: {
        where: RISK_EVIDENCE_WHERE,
        orderBy: [{ occurredAt: "desc" }, { id: "desc" }],
        ...(pagedEvidences ? { skip: (evPage - 1) * evPageSize, take: evPageSize } : {}),
        select: {
          id: true, visitId:true, occurredAt: true, httpStatus: true, authType: true, actorHash: true, sourceIp: true,
          matchedDataTypes: true, matchedPaths: true, matchedCount: true,
          vault: { select: { expiresAt: true } },
          agent: { select: { name: true, mode: true } },
        },
      },
      _count: {
        select: {
          evidences: { where: RISK_EVIDENCE_WHERE },
        },
      },
    },
  });

  if (
    !fact ||
    !isFactEligible({
      excludedAt: fact.excludedAt,
      status: fact.status,
      asset: fact.asset,
      evidenceCount: fact._count.evidences,
    })
  ) {
    return jsonError("Risk fact not found", 404);
  }

  const { _count: factCount, ...factData } = fact;
  const evidencePagination = buildPaginationMeta(factCount.evidences, pagedEvidences ? evPage : 1, pagedEvidences ? evPageSize : Math.max(1, factCount.evidences));

  const ids = factData.evidences.map(ev => ev.id);
  const [summaries, snapshotStatus, verifications, knowledge, incidents, sources] = await Promise.all([
    evidenceSummaries(ids),
    getBatchPersistentRawEvidenceStatus(ids),
    ["confirmed", "fixed"].includes(fact.status) ? verificationHistory(prisma, id, fact.reopenCount) : [],
    factKnowledge(prisma,id,fact.reopenCount),
    prisma.incident.findMany({where:{signals:{some:{kind:"risk",sourceId:id,
      OR:[{reopenCount:fact.reopenCount},...(fact.reopenCount===0?[{reopenCount:null}]:[])]}}},
      select:{id:true,stage:true,businessName:true},orderBy:[{closedAt:{sort:"desc",nulls:"first"}},{openedAt:"desc"}],take:5}),
    evidenceSources(prisma,factData.evidences),
  ]);

  const timeline = factData.evidences.map(ev => ({
    ...ev, maskedRequestJson: summaries.get(ev.id)?.meta ?? {},
  }));
  const external=fact.source==="external";
  const guide=external?externalName(fact.rule.name,fact.rule.code):undefined;
  // Never replace a destroyed or expired snapshot with a different copy.
  const visits=external?timeline.flatMap(ev=>ev.visitId && !ev.maskedRequestJson.businessSnapshot
    ?[{id:ev.visitId,endpointId:fact.endpointId,occurredAt:ev.occurredAt}]:[]):[];
  const alertIds=external?timeline.flatMap(e=>typeof e.maskedRequestJson.externalAlert==="string"?[e.maskedRequestJson.externalAlert]:[]):[];
  const [links,alerts]=await Promise.all([
    visits.length?visitEvidence(visits):[],
    alertIds.length?prisma.externalAlert.findMany({where:{id:{in:alertIds},factId:id},select:{id:true,matchContext:true}}):[],
  ]);
  const related=new Map(links.map(v=>[v.id,v.packet]));
  const positions=new Map(alerts.map(a=>[a.id,a.matchContext]));
  const bulk = isBulkRule(fact.rule.code) && fact.rule.isBuiltin;
  const historical = await historicalPhones(bulk ? timeline.filter(ev =>
    !ev.maskedRequestJson.phoneStats && ev.matchedDataTypes.includes("cn_phone") && ev.matchedDataTypes.includes("aliyun_ak")
  ).map(ev=>ev.id) : []);
  const review = factReview(factData, timeline[0]);
  if (factData.status === "observing" && evidenceReview(timeline[0]?.maskedRequestJson)?.confidence!=="watch") {
    const audit = await prisma.auditLog.findFirst({
      where: {targetType:"risk_fact",targetId:id,action:"fact.review.v1"},
      orderBy:{createdAt:"desc"},select:{detailJson:true},
    });
    const reason = z.object({reason:z.string()}).safeParse(audit?.detailJson);
    if (reason.success) review.reason = reason.data.reason;
  }
  const disputed=fact.endpoint.sensitiveFields.filter(f=>!visibleFields.reviewState.in.includes(f.reviewState));
  fact.endpoint.sensitiveFields=fact.endpoint.sensitiveFields.filter(f=>visibleFields.reviewState.in.includes(f.reviewState));
  const factWithEphemeralFlags = {
    disputedEvidence:timeline.filter(ev=>disputed.some(f=>affectsEvidence(f,ev))).map(ev=>ev.id),
    ...factData,
    evidencePagination,
    reviewFields:fact.endpoint.sensitiveFields.filter(f=>timeline.some(ev=>matchesField(f,ev))),
    verifications,incidents,
    knowledge,
    review,
    evidences: timeline.map(ev => {
      const { maskedRequestJson: meta, vault } = ev;
      const snapshot = snapshotStatus.get(ev.id);
      const linked=ev.visitId?related.get(ev.visitId):null;
      const packetAvailable = !!linked || (!!snapshot && meta.packetSnapshot === true);
      const unavailable = snapshot||linked ? undefined : external&&!meta.businessSnapshot
        ? ev.visitId?"uncollected":"external" : missingPacketState(meta, vault?.expiresAt,
        summaries.get(ev.id)?.hasSummary || ev.agent?.mode !== "unified");
      return {
        id: ev.id, visitId:ev.visitId, occurredAt: ev.occurredAt, httpStatus: ev.httpStatus, authType: ev.authType,
        actorHash: ev.actorHash, sourceIp: ev.sourceIp, webSource:sources.source(fact.asset.host,ev), agent: ev.agent,
        matchedDataTypes: ev.matchedDataTypes, matchedPaths: ev.matchedPaths, matchedCount: ev.matchedCount,
        ...(bulk && {bulk:{windowed:fact.rule.code==="BEHAVIOR_DISTINCT",
          phones:historical.get(ev.id) ?? phoneStatsSchema.safeParse(meta.phoneStats).data}}),
        summary: { riskReview: meta.riskReview, authClue: meta.authClue, behavior: meta.behavior, plaintextHttp: meta.plaintextHttp },
        ...(external&&{external:{alertId:typeof meta.externalAlert==="string"?meta.externalAlert:undefined,signal:guide?.signal,check:guide?.check,
          location:typeof meta.externalAlert==="string"?positions.get(meta.externalAlert)??undefined:undefined,
          packetId:linked?.id??(packetAvailable?ev.id:undefined),
          source:linked?"同次访问 · "+linked.rule:packetAvailable?"检测命中 · 过滤报文":undefined}}),
        unavailable, packetAvailable, businessAvailable: !packetAvailable && meta.businessSnapshot === true && !!snapshot,
        ephemeralAvailable: !!snapshot||!!linked, rawPacket: null, ephemeralExpiresAt: snapshot?.expiresAt ?? linked?.expiresAt ?? null,
        rawStorageMode: snapshot?.storage ?? (linked?"database_encrypted":"none"),
      };
    }),
  };
  return NextResponse.json({ fact: factWithEphemeralFlags, sensitiveFields: fact.endpoint.sensitiveFields },
    { headers: { "Cache-Control": "no-store" } });
}

export async function PATCH(
  req: Request,
  context: { params: Promise<{ id: string }> }
) {
  const auth = requireAdminSession(req);
  if (!auth.ok) return auth.response;

  const { id } = await context.params;
  if (!id) return jsonError("Missing fact id", 400);

  const body = await parseJsonBody(req);
  if (!body.ok) return body.response;

  const parsed = PatchFactSchema.safeParse(body.data);
  if (!parsed.success) {
    return jsonError(parsed.error.flatten().fieldErrors.verification
      ? "请检查核验依据和说明，避免填写敏感信息" : "Invalid fact update payload", 400, parsed.error.flatten());
  }

  const existing = await prisma.riskFact.findUnique({
    where: { id },
    include: {
      asset: { select: { inventoryExcluded: true, exposure:true, environment:true } },
      rule: { select: { code: true } },
      endpoint: {
        include: {
          sensitiveFields: { where:visibleFields,
            select: {
              dataType: true,
              level: true,
              maxBatchCount: true,
              jsonPath: true,
            },
          },
        },
      },
      evidences: {
        where: RISK_EVIDENCE_WHERE,
        orderBy: [{ occurredAt: "desc" }],
        take: 10,
        select: {
          matchedDataTypes: true,
          matchedCount: true,
        },
      },
      _count: {
        select: {
          evidences: { where: RISK_EVIDENCE_WHERE },
        },
      },
    },
  });
  if (
    !existing ||
    !isFactEligible({
      excludedAt: existing.excludedAt,
      status: existing.status,
      asset: existing.asset,
      evidenceCount: existing._count.evidences,
    })
  ) {
    return jsonError("Risk fact not found", 404);
  }

  const data = parsed.data;
  if(data.correction){
    const field=data.correction;
    const reason=data.resolutionNote?.trim();
    if(!reason || reason.length>300 || data.status || data.legalAccess || data.addWhitelist || data.verification)
      return jsonError("字段纠错需单独操作并填写 1 到 300 字理由");
    try{
      await prisma.$transaction(async tx=>{
        const f=await tx.sensitiveField.findFirst({where:{id:field.id,reviewRevision:field.revision,endpointId:existing.endpointId,...visibleFields}});
        if(!f)throw new FieldConflict();
        const ev=await tx.factEvidence.findMany({where:{factId:id,...RISK_EVIDENCE_WHERE,matchedDataTypes:{has:f.dataType},matchedPaths:{has:f.jsonPath}},
          select:{matchedDataTypes:true,matchedPaths:true,maskedRequestJson:true}});
        if(!ev.some(e=>matchesField(f,e)))throw new FieldConflict();
        await changeField(tx,f,{state:"excluded",reason,actor:auth.username});
        await tx.auditLog.create({data:{actor:auth.username,action:"fact.field_correction",targetType:"risk_fact",targetId:id,detailJson:{fieldId:f.id,reason}}});
      });
      return NextResponse.json({ok:true});
    }catch(error){
      if(error instanceof FieldConflict)return jsonError("字段已变化或证据无法对应，请在资产详情复核",409);
      throw error;
    }
  }
  if(data.legalAccess && (data.status!=="false_positive" || !data.resolutionNote))return jsonError("请说明访问合法的依据");
  const check = data.verification;
  if (check && (data.status !== (check.step === "passed" ? "fixed" : "confirmed") || data.addWhitelist)) {
    return jsonError("核验记录与处置动作不一致", 400);
  }
  if (check && check.step !== "confirm" && existing.status !== "confirmed") {
    return jsonError("仅已确认风险可登记复核结果", 409);
  }
  const impact=check?.impact;
  const severity=impact && (existing.severity==="critical" || impact==="bulk" || impact==="cross_account" ? "critical" : "high");
  const markingFalsePositive = data.status === "false_positive";
  const result = await prisma.$transaction(
    async (tx) => {
      const step = check?.step ?? (data.status === "confirmed" ? "confirm" : data.status === "fixed" ? "fixed" : null);
      if (step) {
        const proof = step === "confirm" ? await captureProof(tx,id,check?.evidenceId) : null;
        if (step === "confirm" && !proof) return null;
        await tx.auditLog.create({data:{
          actor:auth.username,action:"fact.verification",targetType:"risk_fact",targetId:id,
          detailJson:{step,proof,...(impact && {impact,previousSeverity:existing.severity,severity}),cycle:existing.reopenCount,method:check?.method ?? "manual",summary:check?.summary ?? ""},
        }});
      }
      const updated = await tx.riskFact.update({
        where: { id, status:existing.status, reopenCount:existing.reopenCount, excludedAt:null },
        data: {
          ...(severity && {severity,priorityScore:computePriorityScore({
            severity,exposure:existing.asset.exposure,environment:existing.asset.environment,
            isShadow:existing.endpoint.isShadow,maxAffectedRecords:existing.maxAffectedRecords,
            occurrenceCount:existing.occurrenceCount,reopenCount:existing.reopenCount,
          })}),
          ...(data.status !== undefined ? { status: data.status } : {}),
          ...(markingFalsePositive ? exclusion(new Date()) : {}),
          ...(data.assignee !== undefined ? { assignee: data.assignee } : {}),
          ...(data.resolutionNote !== undefined
            ? { resolutionNote: data.resolutionNote }
            : {}),
        },
        include: {
          asset: true,
          endpoint: true,
          rule: true,
        },
      });

      if(markingFalsePositive)await recheckBaseline(tx,id);
      let whitelist = null;
      if (data.addWhitelist) {
        const scope = data.whitelistScope ?? "endpoint";
        // Default 30-day TTL when creating a whitelist from a false-positive / fact triage
        const ttlDays =
          data.whitelistTtlDays === undefined ? 30 : data.whitelistTtlDays;
        const expiresAt = computeExpiresAtFromTtlDays(ttlDays);
        const baselineSignature = buildBaselineSignatureFromFact({
          maxAffectedRecords: existing.maxAffectedRecords,
          sensitiveFields: existing.endpoint.sensitiveFields,
          evidences: existing.evidences,
          jsonPathFilter: data.whitelistJsonPath ?? null,
        });

        whitelist = await tx.ingestWhitelist.create({
          data: {
            scope,
            assetId:
              scope === "asset" || scope === "endpoint"
                ? existing.assetId
                : null,
            endpointId: scope === "endpoint" ? existing.endpointId : null,
            ruleCode: existing.rule.code,
            jsonPath: data.whitelistJsonPath ?? null,
            reason:
              data.whitelistReason ||
              data.resolutionNote ||
              `Whitelisted from risk fact ${id}`,
            expiresAt,
            status: "active",
            ...(baselineSignature
              ? {
                  baselineSignatureJson:
                    baselineSignature as unknown as Prisma.InputJsonValue,
                }
              : {}),
          },
        });
      }

      return { updatedFact: updated, createdWhitelist: whitelist };
    }
  ).catch((error:unknown) => {
    if (error && typeof error === "object" && "code" in error && error.code === "P2025") return null;
    throw error;
  });
  if (!result) return jsonError("风险状态或证据已变化，请刷新后重试",409);
  const {updatedFact,createdWhitelist} = result;

  await writeAuditLog({
    actor: auth.username,
    action: "fact.update",
    targetType: "risk_fact",
    targetId: id,
    detailJson: {
      legalAccess:!!data.legalAccess,
      previousStatus: existing.status,
      nextStatus: updatedFact.status,
      assignee: updatedFact.assignee,
      resolutionNote: updatedFact.resolutionNote,
      excludedAt: updatedFact.excludedAt?.toISOString() ?? null,
      excludedReason: updatedFact.excludedReason ?? null,
      whitelistId: createdWhitelist?.id ?? null,
      whitelistExpiresAt: createdWhitelist?.expiresAt?.toISOString() ?? null,
    },
  });

  return NextResponse.json({
    ok: true,
    fact: updatedFact,
    whitelist: createdWhitelist,
  });
}
