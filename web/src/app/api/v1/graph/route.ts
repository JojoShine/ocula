import { visibleFields } from "@/lib/field-review";
import { NextResponse } from "next/server";
import type { Prisma } from "@prisma/client";
import prisma from "@/lib/prisma";
import { requireReadSession } from "@/lib/api-auth";
import { buildFactListWhere } from "@/lib/fact-eligibility";

export type GraphNodeType =
  | "asset"
  | "endpoint"
  | "sensitive_field"
  | "fact"
  | "rule";

export interface GraphNodeDTO {
  id: string;
  nodeType: GraphNodeType;
  label: string;
  subtitle: string;
  severity?: string;
  level?: string;
  isShadow?: boolean;
  meta: Record<string, unknown>;
}

export interface GraphEdgeDTO {
  id: string;
  source: string;
  target: string;
  relation: string;
  weight: number;
}

class GraphBuilder {
  private readonly maxNodes: number;
  private readonly nodeMap = new Map<string, GraphNodeDTO>();
  private readonly edgeMap = new Map<string, GraphEdgeDTO>();

  constructor(maxNodes: number) {
    this.maxNodes = maxNodes;
  }

  get nodeCount(): number {
    return this.nodeMap.size;
  }

  canAdd(extra: number = 1): boolean {
    return this.nodeMap.size + extra <= this.maxNodes;
  }

  hasNode(id: string): boolean {
    return this.nodeMap.has(id);
  }

  addNode(node: GraphNodeDTO): boolean {
    if (this.nodeMap.has(node.id)) return true;
    if (this.nodeMap.size >= this.maxNodes) return false;
    this.nodeMap.set(node.id, node);
    return true;
  }

  addEdge(
    source: string,
    target: string,
    relation: string,
    weight: number = 1
  ): void {
    if (!this.nodeMap.has(source) || !this.nodeMap.has(target)) return;
    const id = `${source}__${relation}__${target}`;
    const existing = this.edgeMap.get(id);
    if (existing) {
      existing.weight = Math.max(existing.weight, weight);
      return;
    }
    this.edgeMap.set(id, {
      id,
      source,
      target,
      relation,
      weight: Math.max(1, weight),
    });
  }

  build(): { nodes: GraphNodeDTO[]; edges: GraphEdgeDTO[] } {
    return {
      nodes: Array.from(this.nodeMap.values()),
      edges: Array.from(this.edgeMap.values()),
    };
  }
}

function assetNode(asset: {
  id: string;
  host: string;
  serviceName: string | null;
  environment: string;
  exposure: string;
  status: string;
  owner: string | null;
}): GraphNodeDTO {
  return {
    id: `asset:${asset.id}`,
    nodeType: "asset",
    label: asset.serviceName || asset.host,
    subtitle: asset.host,
    isShadow: asset.status === "shadow",
    meta: {
      rawId: asset.id,
      host: asset.host,
      serviceName: asset.serviceName,
      environment: asset.environment,
      exposure: asset.exposure,
      status: asset.status,
      owner: asset.owner,
    },
  };
}

function endpointNode(ep: {
  id: string;
  assetId: string;
  method: string;
  normalizedPath: string;
  observedPort: number;
  authType: string;
  isShadow: boolean;
  hitCount: number;
}): GraphNodeDTO {
  return {
    id: `endpoint:${ep.id}`,
    nodeType: "endpoint",
    label: `${ep.method} ${ep.normalizedPath}`,
    subtitle: `auth:${ep.authType} · hits:${ep.hitCount}`,
    isShadow: ep.isShadow,
    meta: {
      rawId: ep.id,
      assetId: ep.assetId,
      method: ep.method,
      normalizedPath: ep.normalizedPath,
      observedPort: ep.observedPort || null,
      authType: ep.authType,
      isShadow: ep.isShadow,
      hitCount: ep.hitCount,
    },
  };
}

function sensitiveFieldNode(sf: {
  id: string;
  endpointId: string;
  direction: string;
  jsonPath: string;
  dataType: string;
  level: string;
  maxBatchCount: number;
  hitCount: number;
}): GraphNodeDTO {
  return {
    id: `sensitive_field:${sf.id}`,
    nodeType: "sensitive_field",
    label: sf.dataType,
    subtitle: `${sf.direction} · ${sf.jsonPath}`,
    level: sf.level,
    meta: {
      rawId: sf.id,
      endpointId: sf.endpointId,
      direction: sf.direction,
      jsonPath: sf.jsonPath,
      dataType: sf.dataType,
      level: sf.level,
      maxBatchCount: sf.maxBatchCount,
      hitCount: sf.hitCount,
    },
  };
}

function factNode(fact: {
  id: string;
  assetId: string;
  endpointId: string;
  ruleId: string;
  title: string;
  severity: string;
  priorityScore: number;
  status: string;
  occurrenceCount: number;
  maxAffectedRecords: number;
}): GraphNodeDTO {
  return {
    id: `fact:${fact.id}`,
    nodeType: "fact",
    label: fact.title,
    subtitle: `${fact.status} · score:${fact.priorityScore} · hits:${fact.occurrenceCount}`,
    severity: fact.severity,
    meta: {
      rawId: fact.id,
      assetId: fact.assetId,
      endpointId: fact.endpointId,
      ruleId: fact.ruleId,
      severity: fact.severity,
      priorityScore: fact.priorityScore,
      status: fact.status,
      occurrenceCount: fact.occurrenceCount,
      maxAffectedRecords: fact.maxAffectedRecords,
    },
  };
}

function ruleNode(rule: {
  id: string;
  code: string;
  name: string;
  category: string;
  severity: string;
  owaspApiTag: string | null;
  inTheWild: boolean;
}): GraphNodeDTO {
  return {
    id: `rule:${rule.id}`,
    nodeType: "rule",
    label: rule.code,
    subtitle: rule.owaspApiTag ? `${rule.name} (${rule.owaspApiTag})` : rule.name,
    severity: rule.severity,
    meta: {
      rawId: rule.id,
      code: rule.code,
      name: rule.name,
      category: rule.category,
      severity: rule.severity,
      owaspApiTag: rule.owaspApiTag,
      inTheWild: rule.inTheWild,
    },
  };
}

export async function GET(req: Request) {
  const auth = await requireReadSession(req);
  if (!auth.ok) return auth.response;

  const { searchParams } = new URL(req.url);
  const assetId = searchParams.get("assetId")?.trim() || undefined;
  const dataType = searchParams.get("dataType")?.trim() || undefined;
  const severity = searchParams.get("severity")?.trim() || undefined;
  const status = searchParams.get("status")?.trim() || undefined;
  const shadowOnly = searchParams.get("shadowOnly") === "true";
  const rawLimit = Number.parseInt(searchParams.get("limit") ?? "180", 10);
  const limit = Number.isFinite(rawLimit)
    ? Math.min(500, Math.max(20, rawLimit))
    : 180;

  const builder = new GraphBuilder(limit);

  const factWhere: Prisma.RiskFactWhereInput = buildFactListWhere({
    status,
    severity,
  });

  // Mode 1: Reverse lineage by dataType (SensitiveField -> ApiEndpoint -> Asset + RiskFact -> RiskRule)
  if (dataType) {
    const sfWhere: Prisma.SensitiveFieldWhereInput = { ...visibleFields,
      dataType,
      endpoint: {
        asset: { inventoryExcluded: false },
        ...(assetId ? { assetId } : {}),
        ...(shadowOnly ? { isShadow: true } : {}),
      },
    };

    const sensitiveFields = await prisma.sensitiveField.findMany({
      where: sfWhere,
      orderBy: [{ level: "desc" }, { hitCount: "desc" }],
      take: limit,
      include: {
        endpoint: {
          include: {
            asset: true,
            riskFacts: {
              where: factWhere,
              orderBy: [{ priorityScore: "desc" }, { lastSeenAt: "desc" }],
              include: { rule: true },
            },
          },
        },
      },
    });

    // Pass 1: Add all matched SensitiveField -> ApiEndpoint -> Asset chains first so reverse lineage is complete
    for (const sf of sensitiveFields) {
      const ep = sf.endpoint;
      const asset = ep.asset;
      const aNode = assetNode(asset);
      const eNode = endpointNode(ep);
      const sfNode = sensitiveFieldNode(sf);

      const needed =
        (builder.hasNode(aNode.id) ? 0 : 1) +
        (builder.hasNode(eNode.id) ? 0 : 1) +
        (builder.hasNode(sfNode.id) ? 0 : 1);
      if (!builder.canAdd(needed)) break;

      builder.addNode(aNode);
      builder.addNode(eNode);
      builder.addNode(sfNode);
      builder.addEdge(aNode.id, eNode.id, "EXPOSES", ep.hitCount);
      builder.addEdge(eNode.id, sfNode.id, "FLOWS_DATA", sf.hitCount);
    }

    // Pass 2: Attach associated RiskFact -> RiskRule for those endpoints
    const seenEndpoints = new Set<string>();
    for (const sf of sensitiveFields) {
      const ep = sf.endpoint;
      if (seenEndpoints.has(ep.id)) continue;
      seenEndpoints.add(ep.id);

      const epNodeId = `endpoint:${ep.id}`;
      if (!builder.hasNode(epNodeId)) continue;

      for (const fact of ep.riskFacts) {
        const fNode = factNode(fact);
        const rNode = ruleNode(fact.rule);
        const needed =
          (builder.hasNode(fNode.id) ? 0 : 1) +
          (builder.hasNode(rNode.id) ? 0 : 1);
        if (!builder.canAdd(needed)) break;

        builder.addNode(fNode);
        builder.addNode(rNode);
        builder.addEdge(epNodeId, fNode.id, "HAS_FACT", fact.occurrenceCount);
        builder.addEdge(fNode.id, rNode.id, "REFERENCES", 1);
      }
    }

    return NextResponse.json(builder.build());
  }

  // Mode 2: Fact-focused view when filtering by severity or status without assetId
  if ((severity || (status && status !== "active")) && !assetId) {
    const facts = await prisma.riskFact.findMany({
      where: {
        AND: [
          factWhere,
          ...(shadowOnly ? [{ endpoint: { isShadow: true } }] : []),
        ],
      },
      orderBy: [{ priorityScore: "desc" }, { lastSeenAt: "desc" }],
      take: limit,
      include: {
        asset: true,
        rule: true,
        endpoint: {
          include: {
            sensitiveFields: { where:visibleFields,
              orderBy: [{ level: "desc" }, { hitCount: "desc" }],
              take: 8,
            },
          },
        },
      },
    });

    // Pass 1: Add Asset -> Endpoint -> Fact -> Rule chains
    for (const fact of facts) {
      const aNode = assetNode(fact.asset);
      const eNode = endpointNode(fact.endpoint);
      const fNode = factNode(fact);
      const rNode = ruleNode(fact.rule);

      const needed =
        (builder.hasNode(aNode.id) ? 0 : 1) +
        (builder.hasNode(eNode.id) ? 0 : 1) +
        (builder.hasNode(fNode.id) ? 0 : 1) +
        (builder.hasNode(rNode.id) ? 0 : 1);
      if (!builder.canAdd(needed)) break;

      builder.addNode(aNode);
      builder.addNode(eNode);
      builder.addNode(fNode);
      builder.addNode(rNode);
      builder.addEdge(aNode.id, eNode.id, "EXPOSES", fact.endpoint.hitCount);
      builder.addEdge(eNode.id, fNode.id, "HAS_FACT", fact.occurrenceCount);
      builder.addEdge(fNode.id, rNode.id, "REFERENCES", 1);
    }

    // Pass 2: Attach sensitive fields for those endpoints
    for (const fact of facts) {
      const epNodeId = `endpoint:${fact.endpoint.id}`;
      if (!builder.hasNode(epNodeId)) continue;
      for (const sf of fact.endpoint.sensitiveFields) {
        const sfNode = sensitiveFieldNode(sf);
        if (!builder.hasNode(sfNode.id) && !builder.canAdd(1)) break;
        builder.addNode(sfNode);
        builder.addEdge(epNodeId, sfNode.id, "FLOWS_DATA", sf.hitCount);
      }
    }

    return NextResponse.json(builder.build());
  }

  // Mode 3: Forward expansion (by assetId) or full overview graph
  if (assetId) {
    const targetAsset = await prisma.asset.findUnique({
      where: { id: assetId, inventoryExcluded: false },
    });
    if (targetAsset) {
      builder.addNode(assetNode(targetAsset));
    }
  }

  const endpoints = await prisma.apiEndpoint.findMany({
    where: {
      resourceKind: "api",
      asset: { inventoryExcluded: false },
      ...(assetId ? { assetId } : {}),
      ...(shadowOnly ? { isShadow: true } : {}),
    },
    orderBy: [{ lastSeenAt: "desc" }],
    take: Math.min(limit, 80),
    include: {
      asset: true,
      sensitiveFields: { where:visibleFields,
        orderBy: [{ level: "desc" }, { hitCount: "desc" }],
        take: 10,
      },
      riskFacts: {
        where: factWhere,
        orderBy: [{ priorityScore: "desc" }, { lastSeenAt: "desc" }],
        take: 10,
        include: { rule: true },
      },
    },
  });

  // Pass 1: Add Asset -> Endpoint backbone
  for (const ep of endpoints) {
    const aNode = assetNode(ep.asset);
    const eNode = endpointNode(ep);
    const needed =
      (builder.hasNode(aNode.id) ? 0 : 1) + (builder.hasNode(eNode.id) ? 0 : 1);
    if (!builder.canAdd(needed)) break;

    builder.addNode(aNode);
    builder.addNode(eNode);
    builder.addEdge(aNode.id, eNode.id, "EXPOSES", ep.hitCount);
  }

  // Pass 2: Add RiskFact -> RiskRule chains
  for (const ep of endpoints) {
    const epNodeId = `endpoint:${ep.id}`;
    if (!builder.hasNode(epNodeId)) continue;

    for (const fact of ep.riskFacts) {
      const fNode = factNode(fact);
      const rNode = ruleNode(fact.rule);
      const needed =
        (builder.hasNode(fNode.id) ? 0 : 1) +
        (builder.hasNode(rNode.id) ? 0 : 1);
      if (!builder.canAdd(needed)) break;

      builder.addNode(fNode);
      builder.addNode(rNode);
      builder.addEdge(epNodeId, fNode.id, "HAS_FACT", fact.occurrenceCount);
      builder.addEdge(fNode.id, rNode.id, "REFERENCES", 1);
    }
  }

  // Pass 3: Add SensitiveField nodes
  for (const ep of endpoints) {
    const epNodeId = `endpoint:${ep.id}`;
    if (!builder.hasNode(epNodeId)) continue;

    for (const sf of ep.sensitiveFields) {
      const sfNode = sensitiveFieldNode(sf);
      if (!builder.hasNode(sfNode.id) && !builder.canAdd(1)) break;

      builder.addNode(sfNode);
      builder.addEdge(epNodeId, sfNode.id, "FLOWS_DATA", sf.hitCount);
    }
  }

  return NextResponse.json(builder.build());
}
