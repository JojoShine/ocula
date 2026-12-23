import { z } from "zod";

const metric = z.number().finite().nonnegative().optional();
export const hostMount = z.object({
  path: z.string().min(2).max(256).regex(/^\/[^\x00-\x1f\x7f]+$/),
  total: z.number().int().positive().safe(),
});
const snapshot = z.object({
  interface: z.string().max(63),
  disk: z.string().max(63),
  mounts: z.array(hostMount).max(32).optional().catch(undefined),
  values: z.object({
    cores: metric, cpuPct: z.number().min(0).max(100).optional(),
    load1: metric, load5: metric, load15: metric,
    memTotal: metric, memAvailable: metric,
    rootTotal: metric, rootUsed: metric, rootAvailable: metric,
    readBps: metric, writeBps: metric, rxBps: metric, txBps: metric,
    tcp: metric, retransPerSec: metric, intervalSec: metric,
  }),
});

export function hostSnapshot(stats: Record<string, unknown> | null) {
  const result = snapshot.safeParse(stats?.host);
  return result.success ? result.data : null;
}

export function usage(used?: number, total?: number) {
  if (!total || used === undefined || used < 0 || used > total) return undefined;
  return used / total * 100;
}

// API batches also update AgentNode.lastHeartbeatAt but do not carry host counters.
export function stampHost(stats: Record<string, unknown> | undefined, now: number) {
  return stats?.host ? { ...stats, hostReceivedAt: now } : stats;
}

export function freshHost(received: unknown, now: number) {
  return typeof received === "number" && received <= now && now - received <= 120000;
}
