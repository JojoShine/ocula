import { createHash } from "node:crypto";
import type { Prisma } from "@prisma/client";
import { assessTraversal, attackObservationKey, TRAVERSAL_RULE } from "./attack-outcome";
import { attackTrace } from "./attack-trace";
import type { IngestEvent } from "./protocol";

interface ObservationContext {
  assetId: string;
  agentId: string | null;
  service: string;
  method: string;
  path: string;
  port: number;
  occurredAt: Date;
  visitId?:string;
  trustedAudit: boolean;
  requestHit: boolean;
}

function attribution(event:IngestEvent,agentId:string|null,visitId?:string) {
  const fields=attackTrace(event,agentId);
  const key=fields.sourceIp ? fields.sourceBasis+":"+fields.sourceIp : event.actorHash === "act_anonymous" ? "" : event.actorHash;
  return {...fields,...(visitId&&{trace:{...fields.trace,visitId}}),sourceKind:agentId?"agent":"har",sourceKey:key?createHash("sha256").update(key).digest("hex"):""};
}

export async function recordRequestObservation(
  db: Prisma.TransactionClient, event: IngestEvent, context: Omit<ObservationContext, "trustedAudit" | "requestHit">,
  ruleCode:string, evidenceId?:string,
) {
  const { assetId, agentId, service, method, path, port, occurredAt } = context;
  const id = attackObservationKey(agentId ?? "har", service + ":" + ruleCode, event.attackRequestId);
  await db.attackObservation.upsert({
    where: { id },
    create: {
      id, assetId, ruleCode, method, normalizedPath: path, observedPort: port, occurredAt,
      ...attribution(event,agentId), httpStatus:event.statusCode, coverage:"unknown",
      ...(evidenceId ? {evidenceId,outcome:"attempt",reason:"request_signal"} :
        {outcome:"blocked",reason:"image_url_denied",blocked:true}),
    },
    update: {},
  });
}

export async function recordTraversalObservation(db: Prisma.TransactionClient, event: IngestEvent, context: ObservationContext) {
  const id = attackObservationKey(context.agentId ?? "har", context.service, event.attackRequestId);
  const audit = context.trustedAudit && event.attackRequestId ? event.traversalAudit ?? [] : [];
  const assessment = assessTraversal(event.traversalResponse, audit, event.statusCode);
  const { assetId, method, path, port, occurredAt } = context;
  const observation = context.requestHit
    ? await db.attackObservation.upsert({
      where: { id },
      create: {
        id, assetId, ruleCode: TRAVERSAL_RULE, method, normalizedPath: path, observedPort: port,
        ...attribution(event,context.agentId,context.visitId), occurredAt, httpStatus: event.statusCode,
        outcome: "attempt", reason: "no_impact_evidence", coverage: assessment.coverage,
      },
      update: {},
    })
    : await db.attackObservation.findUnique({ where: { id } });
  if (!observation || observation.assetId !== assetId || observation.method !== method ||
      observation.normalizedPath !== path || observation.observedPort !== port) {
    return null;
  }

  if (assessment.blocked) {
    await db.attackObservation.updateMany({ where: { id, blocked: false }, data: { blocked: true } });
  }
  if (assessment.outcome === "attempt") {
    if (assessment.coverage === "full") {
      await db.attackObservation.updateMany({
        where: { id, outcome: "attempt", coverage: { not: "full" } }, data: { coverage: "full" },
      });
    }
    return null;
  }
  const update = await db.attackObservation.updateMany({
    where: { id, outcome: assessment.outcome === "impact" ? { not: "impact" } : "attempt" },
    data: {
      outcome: assessment.outcome, reason: assessment.reason,
      ...(assessment.coverage !== "unknown" ? { coverage: assessment.coverage } : {}),
    },
  });
  if (assessment.outcome !== "impact" || update.count !== 1) return null;
  return { id, reason: assessment.reason, occurredAt: observation.occurredAt, httpStatus: observation.httpStatus };
}
