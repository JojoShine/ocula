import { Prisma } from "@prisma/client";
import type { z } from "zod";
import type { hostFilters } from "@/lib/host-filters";
import { systemId } from "@/lib/host-metrics";
import prisma from "@/lib/prisma";

export const activeHost = {
  status: "active", statsJson: { path: ["host", "values"], not: Prisma.AnyNull },
} satisfies Prisma.AgentNodeWhereInput;

export function hostQuery(f: z.infer<typeof hostFilters>) {
  const text = { contains: f.q?.replace(/[\\%_]/g, "\\$&"), mode: "insensitive" as const };
  const common = f.tag ? { hostTags: { has: f.tag } } : f.untagged ? { hostTags: { isEmpty: true } } : {};
  const metrics = [];
  if (f.minCores !== undefined || f.maxCores !== undefined) {
    metrics.push({ path: ["values", "cores"], gte: f.minCores, lte: f.maxCores });
  }
  if (f.minMemory !== undefined || f.maxMemory !== undefined) {
    // Compare the same one-decimal GiB values displayed on the cards.
    metrics.push({ path: ["values", "memTotal"],
      gte: f.minMemory === undefined ? 1 : Math.max(1, Math.ceil((f.minMemory - 0.05) * 2 ** 30)),
      lt: f.maxMemory === undefined ? undefined : Math.ceil((f.maxMemory + 0.05) * 2 ** 30) });
  }
  const systems = f.os === "kylin" ? ["kylin", "kylinos"] :
    f.os === "unknown" ? ["unknown", Prisma.AnyNull] : f.os ? [f.os] : [];
  const ssh: Prisma.SshDeviceWhereInput = {
    ...common, ...(f.q && { OR: [{ name: text }, { host: text }] }),
    AND: [
      ...metrics.map(snapshot => ({ snapshot })),
      ...(f.os ? [{ OR: systems.map(equals => ({ snapshot: { path: ["osId"], equals } })) }] : []),
    ],
  };
  const agentSearch: Prisma.AgentNodeWhereInput[] = [{ name: text }];
  if (f.q && /^[a-f0-9.:]+$/i.test(f.q)) {
    agentSearch.push({ statsJson: { path: ["host", "interfaceIp"], string_contains: f.q.toLowerCase() } });
  }
  const agents: Prisma.AgentNodeWhereInput = {
    ...activeHost, ...common, ...(f.q && { OR: agentSearch }),
    AND: [
      ...metrics.map(m => ({ statsJson: { ...m, path: ["host", ...m.path] } })),
      ...(f.os ? [{ OR: systems.map(equals => ({ statsJson: { path: ["host", "osId"], equals } })) }] : []),
    ],
  };
  return { ssh, agents };
}

// Keep choices stable across filters and pages without loading the snapshots.
export async function monitoredOptions() {
  const rows = await prisma.$queryRaw<{ kind: string; value: string | null }[]>`
    WITH hosts AS (
      SELECT "hostTags", snapshot->>'osId' AS os FROM "SshDevice"
      UNION ALL
      SELECT "hostTags", "statsJson"->'host'->>'osId' AS os FROM "AgentNode"
      WHERE status = 'active' AND jsonb_typeof("statsJson"->'host'->'values') = 'object'
    )
    SELECT 'tag' AS kind, unnest("hostTags") AS value FROM hosts
    UNION
    SELECT 'os', os FROM hosts
    ORDER BY value`;
  const availableTags: string[] = [];
  const systems = new Set<string>();
  for (const {kind, value} of rows) {
    if (kind === "tag") {
      if (value) availableTags.push(value);
    } else {
      const os = systemId.safeParse(value);
      if (os.success) systems.add(os.data === "kylinos" ? "kylin" : os.data);
      else if (value === null) systems.add("unknown");
    }
  }
  return { availableTags, availableSystems: [...systems] };
}
