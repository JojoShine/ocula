import type { Prisma } from "@prisma/client";
import { z } from "zod";
import { sanitizeText } from "./detector";
import { KeyEvidenceSchema } from "./protocol";
import { evidenceReview } from "./risk-review";
import { RISK_EVIDENCE_WHERE } from "./fact-eligibility";

// This text is specifically written for the recipient. Internal disposal notes
// and packet data are never copied into the report.
export function reportText(text: string) {
  const clean = text.replace(/[\u0000-\u001f\u007f\u202a-\u202e\u2066-\u2069]/g, " ").trim();
  if (/-----\s*(?:BEGIN|END)|\b(?:bearer|basic)\s+\S|(?:password|passwd|token|authorization|cookie|api[-_]?key|secret|密码|口令|密钥)\s*["']?\s*[:=：]|[a-z0-9+/_=-]{40,}|https?:\/\/\S+\?/i.test(clean)) {
    return "（敏感内容已省略）";
  }
  return sanitizeText(clean);
}

const impact = z.enum(["credential","unauthorized","bulk","cross_account"]).optional();
export const verificationInput = z.object({
  impact,
  step: z.enum(["confirm","passed","failed"]),
  method: z.enum(["evidence","artifact","owner","manual"]),
  evidenceId: z.string().min(1).max(128).optional(),
  summary: z.string().trim().max(240).refine(v => reportText(v) === v, "请移除凭证或个人信息"),
}).strict().refine(v=>!v.impact || (v.step==="confirm" && !!v.summary)).refine(v => v.step === "confirm" ? !!v.evidenceId && (v.method === "evidence" || !!v.summary) : !!v.summary);

const proofSchema = z.object({
  id: z.string(), time: z.string().datetime(), status: z.number().int(), count: z.number().int(),
  external:z.object({ref:z.string().regex(/^[a-f0-9]{12}$/),received:z.boolean()}).optional(),
  types: z.array(z.string()), paths: z.array(z.string()), keyEvidence: KeyEvidenceSchema.nullable(),
  digest: z.string().regex(/^[a-f0-9]{64}$/).nullable(),
});
const entrySchema = z.object({
  impact,
  step: z.enum(["confirm","passed","failed","fixed"]),
  method: z.enum(["evidence","artifact","owner","manual"]),
  cycle: z.number().int(), summary: z.string(), proof: proofSchema.nullable(),
});
export type Verification = z.infer<typeof entrySchema> & { time: string };
export type VerificationInput = z.infer<typeof verificationInput>;

export async function captureProof(db: Prisma.TransactionClient, factId: string, evidenceId?: string) {
  const row = await db.factEvidence.findFirst({
    where: { ...RISK_EVIDENCE_WHERE, factId, id: evidenceId },
    orderBy: { occurredAt: "desc" },
    select: {id:true, occurredAt:true, httpStatus:true, matchedCount:true, matchedDataTypes:true,
      matchedPaths:true, maskedRequestJson:true},
  });
  if (!row) return null;
  const meta = z.object({artifactSha256: z.string().regex(/^[a-f0-9]{64}$/)}).safeParse(row.maskedRequestJson);
  const external=z.object({externalAlert:z.string().regex(/^[a-f0-9]{64}$/),receivedTime:z.boolean()}).safeParse(row.maskedRequestJson);
  return {
    ...(external.success?{external:{ref:external.data.externalAlert.slice(0,12),received:external.data.receivedTime}}:{}),
    id:row.id, time:row.occurredAt.toISOString(), status:row.httpStatus, count:row.matchedCount,
    types:row.matchedDataTypes.filter(t=>/^[a-z0-9_]{1,36}$/i.test(t)).slice(0,12),
    paths:row.matchedPaths.slice(0,8).map(p=>/^[\w$.\[\]*-]{1,150}$/.test(p) ? reportText(p) : "（字段路径省略）"),
    keyEvidence:evidenceReview(row.maskedRequestJson)?.keyEvidence ?? null,
    digest:meta.success ? meta.data.artifactSha256 : null,
  };
}

export async function verificationHistory(db: Prisma.TransactionClient, id: string, cycle: number) {
  const where = {targetId:id,targetType:"risk_fact",action:"fact.verification",detailJson:{path:["cycle"],equals:cycle}};
  const items = await db.auditLog.findMany({
    where,
    select: {createdAt:true,detailJson:true},orderBy:{createdAt:"desc"},take:20,
  });
  // A long series of failed retests must not displace the original proof.
  if (items.length===20 && !items.some(item=>entrySchema.parse(item.detailJson).step==="confirm")) {
    const confirmation = await db.auditLog.findFirst({
      where:{...where,AND:{detailJson:{path:["step"],equals:"confirm"}}},
      select:{createdAt:true,detailJson:true},orderBy:{createdAt:"desc"},
    });
    if (confirmation) items.push(confirmation);
  }
  return items.map(({createdAt,detailJson}):Verification => ({
    ...entrySchema.parse(detailJson),time:createdAt.toISOString(),
  }));
}
