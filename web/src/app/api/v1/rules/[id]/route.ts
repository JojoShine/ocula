import { NextResponse } from "next/server";
import { Prisma } from "@prisma/client";
import { z } from "zod";
import prisma from "@/lib/prisma";
import { retired } from "@/lib/rule-sources";
import { FIELD_THRESHOLD } from "@/lib/field-threshold";
import { thresholdSchema } from "@/lib/runtime-rules";
import {
  jsonError,
  parseJsonBody,
  requireAdminSession,
  writeAuditLog,
} from "@/lib/api-auth";
import {
  BUILTIN_RULE_VERSION,
  parseLocalOverride,
  type RuleLocalOverride,
} from "@/lib/governance";
import { BUILTIN_RISK_RULES } from "../../../../../../prisma/seed";

const PatchRuleSchema = z.object({
  name: z.string().trim().min(1).max(200).optional(),
  description: z.string().trim().min(1).max(2000).optional(),
  category: z.string().trim().min(1).max(64).optional(),
  severity: z.enum(["critical", "high", "medium", "low"]).optional(),
  owaspApiTag: z.string().trim().max(64).nullable().optional(),
  cveId: z.string().trim().max(64).nullable().optional(),
  inTheWild: z.boolean().optional(),
  enabled: z.boolean().optional(),
  mode: z.enum(["enforce", "observe"]).optional(),
  ruleConfigJson: z.record(z.unknown()).optional(),
  remediation: z.string().trim().min(1).max(2000).optional(),
  resetToBaseline: z.boolean().optional(),
});

export async function PATCH(
  req: Request,
  context: { params: Promise<{ id: string }> }
) {
  const auth = requireAdminSession(req);
  if (!auth.ok) return auth.response;

  const { id } = await context.params;
  if (!id) return jsonError("Missing rule id", 400);

  const body = await parseJsonBody(req);
  if (!body.ok) return body.response;

  const parsed = PatchRuleSchema.safeParse(body.data);
  if (!parsed.success) {
    return jsonError("Invalid rule update payload", 400, parsed.error.flatten());
  }

  const existing = await prisma.riskRule.findUnique({ where: { id } });
  if (!existing) {
    return jsonError("Risk rule not found", 404);
  }

  const data = parsed.data;
  if (data.category==="external_alert" || existing.category==="external_alert" && Object.keys(data).some(k=>k!=="enabled"))
    return jsonError("第三方告警规则只支持启停",409);
  if (existing.category === retired || data.category === retired) return jsonError("已归档的外部规则不可修改",409);
  if (existing.sourceId && Object.keys(data).some(key => key !== "enabled" && key !== "mode")) {
    return jsonError("外部规则的定义由规则源维护，只能调整启停和运行模式",409);
  }

  if (!data.resetToBaseline && (data.category ?? existing.category) === FIELD_THRESHOLD &&
      (existing.isBuiltin || !thresholdSchema.safeParse(data.ruleConfigJson ?? existing.ruleConfigJson).success)) {
    return jsonError("字段阈值仅适用于自定义规则，需要有效的字段位置、数据类型和正整数阈值", 400);
  }

  if (data.resetToBaseline) {
    if (!existing.isBuiltin) {
      return jsonError("Only built-in rules can be reset to baseline", 400);
    }
    const baseline = BUILTIN_RISK_RULES.find((r) => r.code === existing.code);
    if (!baseline) {
      return jsonError(
        `Built-in baseline definition not found for rule ${existing.code}`,
        404
      );
    }

    const resetAt = new Date();
    const updated = await prisma.riskRule.update({
      where: { id },
      data: {
        name: baseline.name,
        description: baseline.description,
        category: baseline.category,
        severity: baseline.severity,
        owaspApiTag: baseline.owaspApiTag,
        cveId: baseline.cveId,
        inTheWild: baseline.inTheWild,
        enabled: true,
        mode: baseline.mode ?? "enforce",
        ruleConfigJson: baseline.ruleConfigJson,
        remediation: baseline.remediation,
        ruleVersion: BUILTIN_RULE_VERSION,
        localOverrideJson: Prisma.DbNull,
        baselineUpdatedAt: resetAt,
      },
    });

    await writeAuditLog({
      actor: auth.username,
      action: "rule.reset_baseline",
      targetType: "risk_rule",
      targetId: id,
      detailJson: {
        code: updated.code,
        resetToBaseline: true,
        ruleVersion: BUILTIN_RULE_VERSION,
      },
    });

    return NextResponse.json({ ok: true, rule: updated });
  }

  const existingOverride: RuleLocalOverride =
    parseLocalOverride(existing.localOverrideJson) ?? {};
  const nextOverride: RuleLocalOverride = { ...existingOverride };
  let overrideTouched = false;

  if (data.enabled !== undefined) {
    nextOverride.enabled = data.enabled;
    overrideTouched = true;
  }
  if (data.severity !== undefined) {
    nextOverride.severity = data.severity;
    overrideTouched = true;
  }
  if (data.mode !== undefined) {
    nextOverride.mode = data.mode;
    overrideTouched = true;
  }
  if (data.inTheWild !== undefined) {
    nextOverride.inTheWild = data.inTheWild;
    overrideTouched = true;
  }
  if (data.remediation !== undefined) {
    nextOverride.remediation = data.remediation;
    overrideTouched = true;
  }

  const updated = await prisma.riskRule.update({
    where: { id, category: { not: retired } },
    data: {
      ...(data.name !== undefined ? { name: data.name } : {}),
      ...(data.description !== undefined
        ? { description: data.description }
        : {}),
      ...(data.category !== undefined ? { category: data.category } : {}),
      ...(data.severity !== undefined ? { severity: data.severity } : {}),
      ...(data.owaspApiTag !== undefined
        ? { owaspApiTag: data.owaspApiTag }
        : {}),
      ...(data.cveId !== undefined ? { cveId: data.cveId } : {}),
      ...(data.inTheWild !== undefined ? { inTheWild: data.inTheWild } : {}),
      ...(data.enabled !== undefined ? { enabled: data.enabled } : {}),
      ...(data.mode !== undefined ? { mode: data.mode } : {}),
      ...(data.ruleConfigJson !== undefined
        ? { ruleConfigJson: data.ruleConfigJson as Prisma.InputJsonValue }
        : {}),
      ...(data.remediation !== undefined
        ? { remediation: data.remediation }
        : {}),
      ...(overrideTouched
        ? {
            localOverrideJson:
              nextOverride as unknown as Prisma.InputJsonValue,
          }
        : {}),
    },
  });

  await writeAuditLog({
    actor: auth.username,
    action: "rule.update",
    targetType: "risk_rule",
    targetId: id,
    detailJson: {
      code: updated.code,
      changes: data as unknown as Prisma.InputJsonValue,
    },
  });

  return NextResponse.json({ ok: true, rule: updated });
}
