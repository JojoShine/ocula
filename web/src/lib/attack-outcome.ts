import { createHash, randomUUID } from "node:crypto";

export const TRAVERSAL_RULE = "PATH_TRAVERSAL_OR_LFI";
export type TraversalResponse = { coverage: "full" | "missing" | "truncated"; fileDisclosed: boolean };
export type TraversalAudit = "gateway_denied" | "unauthorized_read";
export type AttackOutcome = "attempt" | "blocked" | "impact";

export function observeTraversalResponse(
  target: string, body: string, requestText: string, complete: boolean,
): TraversalResponse {
  if (!body) return { coverage: "missing", fileDisclosed: false };
  if (!complete || Buffer.byteLength(body) > 32_768) return { coverage: "truncated", fileDisclosed: false };
  const fileDisclosed = /\/etc\/passwd(?:$|[?&#\s])/i.test(target) &&
    isAccountFile(body) && !requestText.includes(body.trim());
  return { coverage: "full", fileDisclosed };
}

export function isAccountFile(body: string): boolean {
  const lines = body.trim().split(/\r?\n/);
  const recordPattern = /^[a-z_][a-z0-9_.-]*:[x*!]:\d+:\d+:[^:\r\n<>]*:\/[^:\s<>]*:\/[^:\s<>]+$/;
  return lines.length >= 2 && lines.every((line) => recordPattern.test(line)) &&
    lines.filter((line) => line.startsWith("root:x:0:0:")).length === 1 &&
    lines.some((line) => !line.startsWith("root:"));
}

export function assessTraversal(response: TraversalResponse | undefined, audit: TraversalAudit[], httpStatus: number) {
  const blocked = audit.includes("gateway_denied");
  const coverage = response?.coverage ?? "unknown";
  if (response?.coverage === "full" && response.fileDisclosed) {
    return { outcome: "impact", reason: "file_disclosed", blocked, coverage, httpStatus } as const;
  }
  if (audit.includes("unauthorized_read")) {
    return { outcome: "impact", reason: "unauthorized_read", blocked, coverage, httpStatus } as const;
  }
  if (blocked) return { outcome: "blocked", reason: "gateway_denied", blocked, coverage, httpStatus } as const;
  return { outcome: "attempt", reason: "no_impact_evidence", blocked, coverage, httpStatus } as const;
}

export function attackObservationKey(source: string, service: string, requestId?: string) {
  return requestId ? createHash("sha256").update(JSON.stringify([source, service, requestId])).digest("hex") : randomUUID();
}
