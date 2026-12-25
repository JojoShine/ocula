import { optionalPagination } from "@/lib/pagination";
import { NextResponse } from "next/server";
import type { Prisma } from "@prisma/client";
import { z } from "zod";
import prisma from "@/lib/prisma";
import { retired } from "@/lib/rule-sources";
import { FIELD_THRESHOLD } from "@/lib/field-threshold";
import { thresholdSchema } from "@/lib/runtime-rules";
import {
  jsonError,
  parseJsonBody,
  requireAdminSession, requireReadSession,
  writeAuditLog,
} from "@/lib/api-auth";
import { ELIGIBLE_FACT_WHERE } from "@/lib/fact-eligibility";

const CreateRuleSchema = z.object({
  code: z
    .string()
    .trim()
    .min(2)
    .max(64)
    .regex(/^[A-Z0-9_.-]+$/i, "code must contain only letters, digits, _, ., -")
    .transform((v) => v.toUpperCase()),
  name: z.string().trim().min(1).max(200),
  description: z.string().trim().min(1).max(2000),
  category: z.string().trim().min(1).max(64).default("custom"),
  severity: z.enum(["critical", "high", "medium", "low"]),
  owaspApiTag: z.string().trim().max(64).nullable().optional(),
  cveId: z.string().trim().max(64).nullable().optional(),
  inTheWild: z.boolean().default(false),
  enabled: z.boolean().default(true),
  mode: z.enum(["enforce", "observe"]).optional(),
  ruleConfigJson: z.record(z.unknown()).default({}),
  remediation: z.string().trim().min(1).max(2000),
});

export async function GET(req: Request) {
  const auth = await requireReadSession(req);
  if (!auth.ok) return auth.response;

  const params = new URL(req.url).searchParams;
  const where = {category:{not:retired}, sourceId:params.get("sourceId") || undefined};
  const {range, pagination} = await optionalPagination(params, () => prisma.riskRule.count({where}));
  const rules = await prisma.riskRule.findMany({
    ...range, where,
    orderBy: [{ isBuiltin: "desc" }, { createdAt: "desc" }, { id: "asc" }],
    include: {
      source: { select: { name:true, enabled:true } },
      _count: {
        select: {
          riskFacts: {
            where: ELIGIBLE_FACT_WHERE,
          },
        },
      },
    },
  });

  const items = rules.map(({ _count, ...rule }) => ({
    ...rule,
    factsCount: _count.riskFacts,
  }));

  return NextResponse.json({ rules: items, total: pagination?.total ?? items.length, pagination });
}

export async function POST(req: Request) {
  const auth = requireAdminSession(req);
  if (!auth.ok) return auth.response;

  const body = await parseJsonBody(req);
  if (!body.ok) return body.response;

  const parsed = CreateRuleSchema.safeParse(body.data);
  if (!parsed.success) {
    return jsonError("Invalid rule payload", 400, parsed.error.flatten());
  }

  const data = parsed.data;
  if (data.code.startsWith("EXT_") || data.category === retired || data.category==="external_alert") return jsonError("外部规则编号和归档分类为系统保留");
  if (data.category === FIELD_THRESHOLD && !thresholdSchema.safeParse(data.ruleConfigJson).success) {
    return jsonError("请选择有效的字段位置、数据类型和正整数阈值", 400);
  }
  const existing = await prisma.riskRule.findUnique({
    where: { code: data.code },
  });
  if (existing) {
    return jsonError(`Rule code ${data.code} already exists`, 409);
  }

  const rule = await prisma.riskRule.create({
    data: {
      code: data.code,
      name: data.name,
      description: data.description,
      category: data.category,
      severity: data.severity,
      owaspApiTag: data.owaspApiTag ?? null,
      cveId: data.cveId ?? null,
      inTheWild: data.inTheWild,
      enabled: data.enabled,
      mode: data.mode ?? (data.category === FIELD_THRESHOLD ? "observe" : "enforce"),
      isBuiltin: false,
      ruleConfigJson: data.ruleConfigJson as Prisma.InputJsonValue,
      remediation: data.remediation,
    },
  });

  await writeAuditLog({
    actor: auth.username,
    action: "rule.create",
    targetType: "risk_rule",
    targetId: rule.id,
    detailJson: {
      code: rule.code,
      severity: rule.severity,
      inTheWild: rule.inTheWild,
    },
  });

  return NextResponse.json({ ok: true, rule }, { status: 201 });
}
