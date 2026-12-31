import reviewedSites from "./reviewed-sites.json";
import {gatewayRule} from "./alert-providers";
import {externalRuleCode} from "./external-alerts";
import type { Prisma } from "@prisma/client";
import { ACTIVE_FACT_STATUSES } from "./governance";
import { QUERY_RULE, HEADER_RULE, SHADOW_FLOW, PRACTICE_RULES, DATA_RULES, ATTACK_RULES, WEAK_RULE, authTokenIssuancePath, codeLoginPath, codeBindingPath } from "./risk-review";
import { TRAVERSAL_RULE } from "./attack-outcome";

export { ACTIVE_FACT_STATUSES };

// Evidence collection includes watch hits without promoting them into the action queue.
export const PACKET_FACT_STATUSES = [...ACTIVE_FACT_STATUSES, "observing"];

export const RISK_EVIDENCE_WHERE: Prisma.FactEvidenceWhereInput = {
  excludedAt: null,
  OR: [
    { attackImpact: { not: null } },
    { fact: { rule: { code: { not: TRAVERSAL_RULE } } } },
    { fact: { source: { not: "passive_traffic" } } },
  ],
};

export const ELIGIBLE_FACT_WHERE: Prisma.RiskFactWhereInput = {
  // Older releases linked the Sigma availability rule as an external risk.
  AND: {NOT:{source:"external",status:{in:["open","reopened","observing"]},rule:{code:externalRuleCode({provider:"sigma",ruleKey:gatewayRule})}}},
  excludedAt: null,
  status: { not: "false_positive" },
  asset: { inventoryExcluded: false },
  evidences: { some: RISK_EVIDENCE_WHERE },
};

export const PENDING_FACT_WHERE: Prisma.RiskFactWhereInput = {
  ...ELIGIBLE_FACT_WHERE,
  status: { in: [...ACTIVE_FACT_STATUSES] },
};

// Retain low-grade URL findings for governance and evidence review without paging operators.
export const ACTION_QUEUE_FILTER = {
  status:{in:[...ACTIVE_FACT_STATUSES]},
  NOT:{status:"open",severity:"low",rule:{code:QUERY_RULE}},
} satisfies Prisma.RiskFactWhereInput;
export const ACTIONABLE_FACT_WHERE: Prisma.RiskFactWhereInput = {
  ...ELIGIBLE_FACT_WHERE,
  ...ACTION_QUEUE_FILTER,
};

export interface FactFilterParams {
  kind?: string;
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

  if (params.kind==="confirmed") conditions.push({status:"confirmed"});
  // Existing bookmarks use practice for both URL findings and configuration checks.
  if (params.kind==="practice") conditions.push({status:{not:"confirmed"},rule:{code:{in:[QUERY_RULE,HEADER_RULE,SHADOW_FLOW]}}});
  if (params.kind==="hardening") conditions.push({status:{not:"confirmed"},rule:{code:{in:PRACTICE_RULES}}});
  if (params.kind==="data") conditions.push({status:{not:"confirmed"},rule:{code:{in:DATA_RULES}}});
  const attempts = {OR:[{rule:{code:{in:ATTACK_RULES}}},{status:"observing",rule:{code:WEAK_RULE}}]};
  if (params.kind==="attack") conditions.push({status:{not:"confirmed"},...attempts});
  const potential = {status:{not:"confirmed"},NOT:attempts,rule:{code:{notIn:[...PRACTICE_RULES,...DATA_RULES]}}};
  if (params.kind==="potential") conditions.push(potential);
  if (params.kind==="vulnerabilities") conditions.push({OR:[{status:"confirmed"},potential]});

  const status = params.status?.trim();
  const severity = params.severity?.trim();
  const assetId = params.assetId?.trim();
  const endpointId = params.endpointId?.trim();
  const factId = params.factId?.trim();
  const ruleCode = params.ruleCode?.trim();
  const source = params.source?.trim();
  const search = params.search?.trim();

  if (status==="active" && params.kind==="attack") conditions.push({status:{in:PACKET_FACT_STATUSES}});
  else if (status==="active") conditions.push(ACTION_QUEUE_FILTER);
  else if (status) {
    if (status === "fixed" || status === "mitigated") {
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
  /(?:^|\/)(?:auth|login|signin|sign-in|token|oauth2?|oidc|session)(?:\/|$)/i;

export function isBenignAuthJwtOnlyResponse(
  pathTemplate: string,
  responseDataTypes: string[]
): boolean {
  const cleanPath = pathTemplate.trim().split("?")[0]?.split("#")[0] ?? "";
  if (!cleanPath || !(AUTH_ISSUANCE_PATH_RE.test(cleanPath) || authTokenIssuancePath(cleanPath) || codeLoginPath(cleanPath) || codeBindingPath(cleanPath))) {
    return false;
  }
  const normalized = responseDataTypes
    .map((item) => item.trim().toLowerCase())
    .filter((item) => item.length > 0);
  if (normalized.length === 0) {
    return false;
  }
  return normalized.every((item) => item === "jwt");
}

export function isBenignAuthJwtResponseSecretHit(
  pathTemplate: string,
  responseSecretDataTypes: string[]
): boolean {
  // Binding decisions also check local rule overrides during ingestion.
  return !codeBindingPath(pathTemplate) && isBenignAuthJwtOnlyResponse(pathTemplate, responseSecretDataTypes);
}

export function isBenignAuthCredentialShadowFlow(
  pathTemplate: string,
  findings: Array<{ direction: string; dataType: string }>
): boolean {
  const cleanPath = pathTemplate.trim().split("?")[0]?.split("#")[0] ?? "";
  if (!cleanPath || !AUTH_ISSUANCE_PATH_RE.test(cleanPath)) {
    return false;
  }
  if (findings.length === 0) {
    return false;
  }
  return findings.every((finding) => {
    const direction = finding.direction.trim().toLowerCase();
    const dataType = finding.dataType.trim().toLowerCase();
    return (
      (direction === "request_body" && dataType === "password") ||
      (direction === "response_body" && dataType === "jwt")
    );
  });
}

export const LOOPBACK_CLEARTEXT_PASSWORD_TITLE_PREFIX =
  "登录密码经 HTTPS 后本机回环明文转发（建议前端加密加固）";

const LOOPBACK_URL_HOST_RE =
  /^(?:localhost|::1|\[::1\]|127(?:\.\d{1,3}){3}|0\.0\.0\.0)$/i;

function readHeaderCaseInsensitive(
  headers: Record<string, string> | null | undefined,
  targetName: string
): string | undefined {
  if (!headers) return undefined;
  const lowerTarget = targetName.toLowerCase();
  for (const [key, value] of Object.entries(headers)) {
    if (key.trim().toLowerCase() === lowerTarget && typeof value === "string") {
      return value;
    }
  }
  return undefined;
}

function isExternalPlaintextHttpUrl(rawValue: string | undefined): boolean {
  if (!rawValue) return false;
  const trimmed = rawValue.trim();
  if (!/^http:\/\//i.test(trimmed)) {
    return false;
  }
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== "http:") return false;
    const hostname = parsed.hostname.toLowerCase().replace(/\.$/, "");
    if (!hostname) return false;
    return !LOOPBACK_URL_HOST_RE.test(hostname);
  } catch {
    return true;
  }
}

export interface LoopbackPlaintextPasswordParams {
  plaintextHttp?: { scope?: string; destinationPort?: number } | null;
  transport?: string | null;
  requestHeaders?: Record<string, string> | null;
}

export function isHttpsTerminatedLoopbackPlaintextPassword(
  params: LoopbackPlaintextPasswordParams
): boolean {
  const scope = params.plaintextHttp?.scope?.trim().toLowerCase();
  const transport = params.transport?.trim().toLowerCase();

  if (scope === "non_loopback") {
    return false;
  }
  const isLoopbackHop = scope === "loopback" || transport === "loopback_http";
  if (!isLoopbackHop) {
    return false;
  }

  const forwardedProto = readHeaderCaseInsensitive(
    params.requestHeaders,
    "x-forwarded-proto"
  );
  if (forwardedProto) {
    const clientProto = forwardedProto.split(",")[0]?.trim().toLowerCase();
    if (clientProto === "http") {
      return false;
    }
  }

  const origin = readHeaderCaseInsensitive(params.requestHeaders, "origin");
  if (isExternalPlaintextHttpUrl(origin)) {
    return false;
  }

  const referer = readHeaderCaseInsensitive(params.requestHeaders, "referer");
  if (isExternalPlaintextHttpUrl(referer)) {
    return false;
  }

  return true;
}

const REVIEWED_PROTOTYPE_MOCK_PATH_RE =
  /^\/task-sprite\/library\/preview-sandbox\/[^/]+\/bundle\/prototype\/js\/(mock-data|data)\.js$/;
const PROTOTYPE_MOCK_DECLARATION_RE = /原型演示|Mock\s*数据层|虚构数据/i;
const FORBIDDEN_PREVIEW_SECRET_TYPES = new Set([
  "aliyun_ak",
  "aws_ak",
  "private_key",
  "password",
  "secret_key",
  "jwt",
  "api_key",
  "generic_secret",
  "db_uri",
]);

export interface ReviewedPrototypeMockPreviewParams {
  host: string;
  method: string;
  pathTemplate: string;
  responseSnippet?: string | null;
  responseDataTypes: string[];
}

export function isReviewedPrototypeMockPreviewHit(
  params: ReviewedPrototypeMockPreviewParams
): boolean {
  const host = params.host.trim().toLowerCase().replace(/\.$/, "");
  if (!reviewedSites.host || host !== reviewedSites.host) {
    return false;
  }
  if (params.method.trim().toUpperCase() !== "GET") {
    return false;
  }
  const cleanPath = params.pathTemplate.trim().split("?")[0]?.split("#")[0] ?? "";
  if (!REVIEWED_PROTOTYPE_MOCK_PATH_RE.test(cleanPath)) {
    return false;
  }
  const snippet = params.responseSnippet ?? "";
  if (!PROTOTYPE_MOCK_DECLARATION_RE.test(snippet)) {
    return false;
  }
  const normalizedTypes = params.responseDataTypes
    .map((item) => item.trim().toLowerCase())
    .filter((item) => item.length > 0);
  if (normalizedTypes.some((item) => FORBIDDEN_PREVIEW_SECRET_TYPES.has(item))) {
    return false;
  }
  return true;
}
