import prisma from "./prisma";
import { ALL_SCAN_PROFILES } from "./active-probes";
import { launchScanJobInBackground } from "./active-scanner";

const globalForScanScheduler = globalThis as unknown as {
  __oculaScanScheduler?: ReturnType<typeof setInterval>;
};

const SCHEDULER_INTERVAL_MS = 60_000;

/**
 * Computes the next weekly local run timestamp for (dayOfWeek, hour, minute).
 * dayOfWeek follows JS Date convention: 0 = Sunday .. 6 = Saturday.
 * If this week's target timestamp has already passed (or equals now), advances by 7 days.
 */
export function computeNextWeeklyRun(
  dayOfWeek: number,
  hour: number,
  minute: number,
  now?: Date
): Date {
  const ref = now ? new Date(now.getTime()) : new Date();
  const safeDay = ((Math.trunc(dayOfWeek) % 7) + 7) % 7;
  const safeHour = Math.min(23, Math.max(0, Math.trunc(hour)));
  const safeMinute = Math.min(59, Math.max(0, Math.trunc(minute)));

  const diffDays = (safeDay - ref.getDay() + 7) % 7;
  const candidate = new Date(ref.getTime());
  candidate.setDate(ref.getDate() + diffDays);
  candidate.setHours(safeHour, safeMinute, 0, 0);

  if (candidate.getTime() <= ref.getTime()) {
    candidate.setDate(candidate.getDate() + 7);
  }
  return candidate;
}

/**
 * Checks the default weekly scan schedule. When enabled and due, advances nextRunAt,
 * creates a scheduled ScanJob for all authorized assets, and launches it in the background.
 */
export async function checkAndRunScheduledScan(): Promise<string | null> {
  const schedule = await prisma.scanSchedule.findUnique({
    where: { id: "default" },
  });
  if (!schedule || !schedule.enabled || !schedule.nextRunAt) {
    return null;
  }

  const now = new Date();
  if (schedule.nextRunAt.getTime() > now.getTime()) {
    return null;
  }

  const nextRunAt = computeNextWeeklyRun(
    schedule.dayOfWeek,
    schedule.hour,
    schedule.minute,
    now
  );

  // Optimistic claim so overlapping ticks cannot fire duplicate jobs
  const claimed = await prisma.scanSchedule.updateMany({
    where: {
      id: "default",
      enabled: true,
      nextRunAt: { lte: now },
    },
    data: {
      lastRunAt: now,
      nextRunAt,
    },
  });
  if (claimed.count === 0) {
    return null;
  }

  const authorizedAssets = await prisma.asset.findMany({
    where: { scanAuthorized: true },
    select: { id: true },
  });
  if (authorizedAssets.length === 0) {
    return null;
  }

  const profiles =
    schedule.profiles.length > 0 ? schedule.profiles : [...ALL_SCAN_PROFILES];

  const job = await prisma.scanJob.create({
    data: {
      trigger: "scheduled",
      actor: "scheduler",
      assetIds: authorizedAssets.map((a) => a.id),
      profiles,
      status: "queued",
      totalTargets: authorizedAssets.length,
    },
  });

  launchScanJobInBackground(job.id);
  return job.id;
}

/**
 * Ensures the singleton 60-second background scan scheduler loop is started.
 * Uses timer.unref() so it never prevents test runners or CLI scripts from exiting.
 */
export function ensureScanSchedulerStarted(): void {
  if (globalForScanScheduler.__oculaScanScheduler) {
    return;
  }

  const timer = setInterval(() => {
    void checkAndRunScheduledScan().catch((err) => {
      console.error("[ocula:scan-scheduler] tick failed:", err);
    });
  }, SCHEDULER_INTERVAL_MS);

  if (typeof timer.unref === "function") {
    timer.unref();
  }

  globalForScanScheduler.__oculaScanScheduler = timer;
}
