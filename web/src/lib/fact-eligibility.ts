import type { Prisma } from "@prisma/client";
import { ACTIVE_FACT_STATUSES } from "./governance";

export { ACTIVE_FACT_STATUSES };

export const ELIGIBLE_FACT_WHERE: Prisma.RiskFactWhereInput = {
  excludedAt: null,
  status: { not: "false_positive" },
  asset: { inventoryExcluded: false },
  evidences: { some: {} },
};

export const ACTIONABLE_FACT_WHERE: Prisma.RiskFactWhereInput = {
  ...ELIGIBLE_FACT_WHERE,
  status: { in: [...ACTIVE_FACT_STATUSES] },
};

export interface FactFilterParams {
  status?: string;
  severity?: string;
  assetId?: string;
  endpointId?: string;
  factId?: string;
  ruleCode?: string;
  source?: string;
  search?: string;
}

export function buildFactListWhere(
  params: FactFilterParams = {}
): Prisma.RiskFactWhereInput {
  const conditions: Prisma.RiskFactWhereInput[] = [ELIGIBLE_FACT_WHERE];

  const status = params.status?.trim();
  const severity = params.severity?.trim();
  const assetId = params.assetId?.trim();
  const endpointId = params.endpointId?.trim();
  const factId = params.factId?.trim();
  const ruleCode = params.ruleCode?.trim();
  const source = params.source?.trim();
  const search = params.search?.trim();

  if (status) {
    if (status === "active") {
      conditions.push({ status: { in: [...ACTIVE_FACT_STATUSES] } });
    } else if (status === "fixed" || status === "mitigated") {
      conditions.push({ status: { in: ["fixed", "mitigated"] } });
    } else {
      conditions.push({ status });
    }
  }

  if (severity) {
    conditions.push({ severity });
  }
  if (assetId) {
    conditions.push({ assetId });
  }
  if (endpointId) {
    conditions.push({ endpointId });
  }
  if (factId) {
    conditions.push({ id: factId });
  }
  if (ruleCode) {
    conditions.push({ rule: { code: ruleCode } });
  }
  if (source) {
    conditions.push({ source });
  }
  if (search) {
    conditions.push({
      OR: [
        { title: { contains: search, mode: "insensitive" } },
        { asset: { host: { contains: search, mode: "insensitive" } } },
        {
          endpoint: {
            normalizedPath: { contains: search, mode: "insensitive" },
          },
        },
        { rule: { code: { contains: search, mode: "insensitive" } } },
        { rule: { name: { contains: search, mode: "insensitive" } } },
      ],
    });
  }

  return { AND: conditions };
}

export function isFactEligible(fact: {
  excludedAt?: Date | string | null;
  status: string;
  asset?: { inventoryExcluded?: boolean } | null;
  evidenceCount?: number;
  evidences?: unknown[];
  _count?: { evidences?: number } | null;
}): boolean {
  if (fact.excludedAt != null) return false;
  if (fact.status === "false_positive") return false;
  if (fact.asset?.inventoryExcluded) return false;

  const evidenceCount =
    typeof fact.evidenceCount === "number"
      ? fact.evidenceCount
      : typeof fact._count?.evidences === "number"
        ? fact._count.evidences
        : Array.isArray(fact.evidences)
          ? fact.evidences.length
          : 0;

  return evidenceCount > 0;
}

export const AUTH_ISSUANCE_PATH_RE =
  /(?:^|\/)(?:auth|login|signin|sign-in|token|oauth|session)(?:\/|$)/i;

export function isBenignAuthJwtResponseSecretHit(
  pathTemplate: string,
  responseSecretDataTypes: string[]
): boolean {
  if (!pathTemplate || !AUTH_ISSUANCE_PATH_RE.test(pathTemplate)) {
    return false;
  }
  const normalized = responseSecretDataTypes
    .map((item) => item.trim().toLowerCase())
    .filter((item) => item.length > 0);
  if (normalized.length === 0) {
    return false;
  }
  return normalized.every((item) => item === "jwt");
}
