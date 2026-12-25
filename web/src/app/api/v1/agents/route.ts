import { desiredPolicy } from "@/lib/agent-policy";
import { agentFilters, nodeStatus } from "@/lib/agent-management";
import { buildPaginationMeta, parsePaginationParams } from "@/lib/pagination";
import { collections } from "@/lib/agent-log-sources";
import { discovery } from "@/lib/log-discovery";
import { releaseVersion } from "@/lib/agent-deploy";
import { NextResponse } from "next/server";
import { z } from "zod";
import prisma from "@/lib/prisma";
import { generateAgentToken } from "@/lib/auth";
import { freshHost } from "@/lib/host-metrics";
import { AgentModeSchema } from "@/lib/protocol";
import {
  jsonError,
  parseJsonBody,
  requireAdminSession, requireReadSession,
  writeAuditLog,
} from "@/lib/api-auth";

const CreateAgentSchema = z.object({
  name: z.string().trim().min(1, "name is required").max(120),
  mode: AgentModeSchema.default("sniff"),
});

const ONLINE_WINDOW_MS = 2 * 60 * 1000;

export async function GET(req: Request) {
  const auth = await requireReadSession(req);
  if (!auth.ok) return auth.response;

  const [agents, sshDevices] = await Promise.all([
    prisma.agentNode.findMany({
      orderBy: [{ createdAt: "desc" }, { id: "asc" }],
      select: {
        id: true,
        name: true,
        tokenPrefix: true,
        mode: true,
        version: true,
        status: true,
        lastHeartbeatAt: true,
        statsJson: true,
        logCollection: true,
        logDiscovery: true,
        collectionPolicy: true,
        flowEpoch:true,flowDNS:true,flowProcess:true,
        createdAt: true,
      },
    }),
    prisma.sshDevice.findMany({
      where: { paused: false },
      orderBy: [{ port: "asc" }, { id: "asc" }],
      select: { id: true, name: true, host: true, port: true, username: true },
    }),
  ]);
  const sshByHost = new Map<string, (typeof sshDevices)[number]>();
  for (const dev of sshDevices) {
    if (!sshByHost.has(dev.host)) sshByHost.set(dev.host, dev);
  }
  const matchSshDevice = (name: string, statsJson: unknown) => {
    const hostObj = statsJson && typeof statsJson === "object" && !Array.isArray(statsJson)
      ? (statsJson as { host?: { interfaceIp?: unknown } }).host : undefined;
    const ifaceIp = typeof hostObj?.interfaceIp === "string" ? hostObj.interfaceIp.trim() : "";
    if (ifaceIp && sshByHost.has(ifaceIp)) return sshByHost.get(ifaceIp)!;
    const ipMatch = name.match(/\b(\d{1,3}(?:\.\d{1,3}){3})\b/);
    if (ipMatch && sshByHost.has(ipMatch[1])) return sshByHost.get(ipMatch[1])!;
    return null;
  };

  const nowMs = Date.now();
  const items = agents.map(({logDiscovery,collectionPolicy,flowEpoch,...agent}) => {
    const inventory = discovery.safeParse(logDiscovery).data;
    const sources = collections(agent.logCollection);
    const sshDevice = agent.status === "active" ? matchSshDevice(agent.name, agent.statsJson) : null;
    return {
      ...agent,
      ...(sshDevice ? { sshDevice } : {}),
      logCollection: sources[0]??null,
      logCollections: sources,
      ...(agent.mode==="unified" ? {
        collectionPolicy:desiredPolicy(collectionPolicy),flowEnabled:!!flowEpoch,
        pendingLogs:inventory?.candidates.filter(file=>!sources.some(s=>s.path===file.path)).length,
        serviceCount:inventory?.services.length,
      } : {}),
      logChanges: inventory?.changes.length??0,
      hostFresh: freshHost((agent.statsJson as Record<string, unknown> | null)?.hostReceivedAt, nowMs),
      online:
        agent.status === "active" &&
        agent.lastHeartbeatAt !== null &&
        nowMs - agent.lastHeartbeatAt.getTime() <= ONLINE_WINDOW_MS,
    };
  });

  const release = await releaseVersion();
  const params = new URL(req.url).searchParams;
  if (params.get("view") === "nodes") {
    const {page, pageSize} = parsePaginationParams(params, {defaultPageSize: 10, maxPageSize: 50});
    const query = (params.get("q") ?? "").trim().toLowerCase();
    const filter = params.get("filter") || agentFilters[0];
    const counts: Record<string, number> = Object.fromEntries(agentFilters.map(label => [label, 0]));
    let changes = 0;
    const matched = items.filter(a => {
      const statsJson = a.statsJson && typeof a.statsJson === "object" && !Array.isArray(a.statsJson) ? a.statsJson : null;
      const {tags} = nodeStatus({...a, statsJson}, release, nowMs);
      for (const tag of tags) counts[tag]++;
      if (a.status === "active") changes += a.logChanges;
      return tags.includes(filter) && [a.name,a.tokenPrefix,a.mode,a.version].join(" ").toLowerCase().includes(query);
    });
    const focus = params.get("focus");
    const index = focus ? matched.findIndex(a => a.id === focus) : -1;
    if (index > 0) matched.unshift(...matched.splice(index, 1));
    const pagination = buildPaginationMeta(matched.length, page, pageSize);
    const start = (pagination.page - 1) * pageSize;
    return NextResponse.json({ agents: matched.slice(start, start + pageSize), release, total: matched.length,
      summary: {counts, changes, at: nowMs, page: pagination.page, total: matched.length} });
  }
  return NextResponse.json({ agents: items, total: items.length, release });
}

export async function POST(req: Request) {
  const auth = requireAdminSession(req);
  if (!auth.ok) return auth.response;

  const body = await parseJsonBody(req);
  if (!body.ok) return body.response;

  const parsed = CreateAgentSchema.safeParse(body.data);
  if (!parsed.success) {
    return jsonError("Invalid agent payload", 400, parsed.error.flatten());
  }

  const { token, tokenHash, tokenPrefix } = generateAgentToken();

  const agent = await prisma.agentNode.create({
    data: {
      name: parsed.data.name,
      mode: parsed.data.mode,
      tokenHash,
      tokenPrefix,
      status: "active",
    },
    select: {
      id: true,
      name: true,
      tokenPrefix: true,
      mode: true,
      version: true,
      status: true,
      lastHeartbeatAt: true,
      statsJson: true,
      logCollection: true,
      createdAt: true,
    },
  });

  await writeAuditLog({
    actor: auth.username,
    action: "agent.create",
    targetType: "agent",
    targetId: agent.id,
    detailJson: {
      name: agent.name,
      mode: agent.mode,
      tokenPrefix: agent.tokenPrefix,
    },
  });

  return NextResponse.json(
    {
      ok: true,
      agent: { ...agent, online: false },
      token,
    },
    { status: 201 }
  );
}
