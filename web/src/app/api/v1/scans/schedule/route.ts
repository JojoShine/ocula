import { NextResponse } from "next/server";
import { z } from "zod";
import prisma from "@/lib/prisma";
import {
  jsonError,
  parseJsonBody,
  requireAdminSession,
  writeAuditLog,
} from "@/lib/api-auth";
import { ALL_SCAN_PROFILES } from "@/lib/active-probes";
import {
  computeNextWeeklyRun,
  ensureScanSchedulerStarted,
} from "@/lib/scan-scheduler";

const ScanProfileEnum = z.enum([
  "exposures",
  "headers_cors",
  "tls",
  "api_reverify",
  "nuclei_cve",
]);

const UpdateScheduleSchema = z.object({
  name: z.string().trim().min(1).max(120).optional(),
  enabled: z.boolean(),
  dayOfWeek: z.number().int().min(0).max(6),
  hour: z.number().int().min(0).max(23),
  minute: z.number().int().min(0).max(59),
  profiles: z.array(ScanProfileEnum).min(1).max(10),
  includeAllAuthorized: z.boolean(),
});

export async function GET(req: Request) {
  const auth = requireAdminSession(req);
  if (!auth.ok) return auth.response;

  ensureScanSchedulerStarted();

  const schedule = await prisma.scanSchedule.upsert({
    where: { id: "default" },
    create: {
      id: "default",
      name: "每周自动安全体检",
      enabled: false,
      dayOfWeek: 1,
      hour: 3,
      minute: 0,
      profiles: [...ALL_SCAN_PROFILES],
      includeAllAuthorized: true,
    },
    update: {},
  });

  return NextResponse.json({ schedule });
}

export async function PUT(req: Request) {
  const auth = requireAdminSession(req);
  if (!auth.ok) return auth.response;

  ensureScanSchedulerStarted();

  const body = await parseJsonBody(req);
  if (!body.ok) return body.response;

  const parsed = UpdateScheduleSchema.safeParse(body.data);
  if (!parsed.success) {
    return jsonError("定时扫描配置校验失败", 400, parsed.error.flatten());
  }

  const data = parsed.data;
  const profiles = Array.from(new Set(data.profiles));
  const nextRunAt = data.enabled
    ? computeNextWeeklyRun(data.dayOfWeek, data.hour, data.minute)
    : null;

  const schedule = await prisma.scanSchedule.upsert({
    where: { id: "default" },
    create: {
      id: "default",
      name: data.name ?? "每周自动安全体检",
      enabled: data.enabled,
      dayOfWeek: data.dayOfWeek,
      hour: data.hour,
      minute: data.minute,
      profiles,
      includeAllAuthorized: data.includeAllAuthorized,
      nextRunAt,
    },
    update: {
      ...(data.name !== undefined ? { name: data.name } : {}),
      enabled: data.enabled,
      dayOfWeek: data.dayOfWeek,
      hour: data.hour,
      minute: data.minute,
      profiles,
      includeAllAuthorized: data.includeAllAuthorized,
      nextRunAt,
    },
  });

  await writeAuditLog({
    actor: auth.username,
    action: "scan_schedule.update",
    targetType: "scan_schedule",
    targetId: "default",
    detailJson: {
      enabled: schedule.enabled,
      dayOfWeek: schedule.dayOfWeek,
      hour: schedule.hour,
      minute: schedule.minute,
      profiles: schedule.profiles,
      includeAllAuthorized: schedule.includeAllAuthorized,
      nextRunAt: schedule.nextRunAt ? schedule.nextRunAt.toISOString() : null,
    },
  });

  return NextResponse.json({ ok: true, schedule });
}
