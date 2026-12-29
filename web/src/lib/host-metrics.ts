import {hostSecurity,serviceLogs} from "./host-security";
import { z } from "zod";

const metric = z.number().finite().nonnegative().optional();
const mountBytes = z.number().int().nonnegative().safe();
const mount = z.object({
  path: z.string().min(2).max(256).regex(/^(?:\/[^\x00-\x1f\x7f]+|[A-Z]:)$/),
  total: mountBytes.positive(),
  used: mountBytes.optional().catch(undefined),
  available: mountBytes.optional().catch(undefined),
});
export const hostMount = mount.transform<z.infer<typeof mount>>(({path,total,used,available}) => {
  if (used === undefined || available === undefined || used + available > total) return {path,total};
  return {path,total,used,available};
});
const releaseField = z.string().trim().min(1).max(192).regex(/^[^\x00-\x1f\x7f]+$/).optional().catch(undefined);
export const systemId = z.string().toLowerCase().regex(/^[a-z0-9._-]{1,48}$/);
export const hostSystem = z.object({
  osId: systemId.optional().catch(undefined),
  osName: releaseField,
  osVersion: releaseField,
  kernel: z.string().regex(/^[a-zA-Z0-9._+~-]{1,128}$/).optional().catch(undefined),
});
export type HostSystem = z.infer<typeof hostSystem>;

export function systemLabel({osId,osName,osVersion}:HostSystem) {
  if (osId==="kylin" || osId==="kylinos") {
    const version = osName?.match(/\bV\d+(?:\.\d+)*(?:\s*SP\d+)?/i)?.[0] || osVersion;
    return ["银河麒麟",version].filter(Boolean).join(" ");
  }
  const name=osName || osId;
  if (!name) return "系统未识别";
  return osVersion && !name.includes(osVersion) ? name+" "+osVersion : name;
}

const windowsChannel = z.object({
  count:z.number().int().min(0).max(256),
  recent:z.array(z.object({id:z.number().int().min(0).max(65535),provider:z.string().max(192),at:z.string().datetime()})).max(3).optional(),
}).nullable();

export const windowsInventory=z.object({
  rdp:z.boolean().optional(),smb1:z.boolean().optional(),startupChanged:z.boolean().optional(),
  partial:z.boolean().optional(),tcpReadable:z.boolean(),
  listening:mountBytes,established:mountBytes,
  top:z.array(z.object({pid:mountBytes,name:z.string().max(96),rss:mountBytes.optional(),cpu:z.number().min(0).max(100).optional()})).max(12).optional(),
  sockets:z.array(z.object({pid:mountBytes,name:z.string().max(96).optional(),local:z.string().max(64),remote:z.string().max(64).optional()})).max(128).optional(),
});
export const windowsEvents=z.object({
  failedLogons:windowsChannel,systemErrors:windowsChannel,applicationErrors:windowsChannel,
  rdpAuth:windowsChannel.optional(),accountChanges:windowsChannel.optional(),groupChanges:windowsChannel.optional(),
  tasks:windowsChannel.optional(),services:windowsChannel.optional(),defender:windowsChannel.optional(),
  powershell:windowsChannel.optional(),auditCleared:windowsChannel.optional(),
});
const snapshot = hostSystem.extend({
  windowsInventory:windowsInventory.optional().catch(undefined),
  windowsEvents:windowsEvents.optional().catch(undefined),
  serviceLogs:serviceLogs.optional().catch(undefined),
  security:hostSecurity.optional().catch(undefined),
  interface: z.string().max(63),
  interfaceIp: z.string().ip().optional().catch(undefined),
  disk: z.string().max(63),
  mounts: z.array(hostMount).max(32).optional().catch(undefined),
  blockLayout: z.string().max(16384).optional().catch(undefined),
  values: z.object({
    processes: metric, cores: metric, cpuPct: z.number().min(0).max(100).optional(),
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
