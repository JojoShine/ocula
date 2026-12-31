import { z } from "zod";

export const DirectionSchema = z.enum([
  "query",
  "header",
  "request_body",
  "response_body",
]);
export type FindingDirection = z.infer<typeof DirectionSchema>;

export const AuthTypeSchema = z.enum([
  "none",
  "bearer",
  "cookie",
  "api_key",
  "basic",
]);
export type AuthType = z.infer<typeof AuthTypeSchema>;

export const SensitivityLevelSchema = z.enum(["L1", "L2", "L3", "L4"]);
export type SensitivityLevel = z.infer<typeof SensitivityLevelSchema>;

export const AgentModeSchema = z.enum(["sniff", "proxy", "mirror", "replay", "logs", "unified"]);
export type AgentMode = z.infer<typeof AgentModeSchema>;

export const KeyEvidenceSchema = z.enum([
  "pem_parsed", "pem_encrypted", "pem_fragment", "secret_complex", "secret_possible", "secret_weak",
]);
export type KeyEvidence = z.infer<typeof KeyEvidenceSchema>;

export const IngestFindingSchema = z.object({
  artifactSha256: z.string().regex(/^[a-f0-9]{64}$/).optional(),
  keyEvidence: KeyEvidenceSchema.optional(),
  direction: DirectionSchema,
  jsonPath: z.string().trim().min(1).max(512),
  dataType: z.string().trim().min(1).max(64),
  level: SensitivityLevelSchema,
  matchedCount: z.number().int().min(1).default(1),
  maskedSample: z.string().max(256).default(""),
}).refine(f => !f.keyEvidence || f.dataType === (f.keyEvidence.startsWith("pem_") ? "private_key" : "secret_key"),
  { message: "Key evidence must match the finding type" });
export type IngestFinding = z.infer<typeof IngestFindingSchema>;

export const SecuritySignalTypeSchema = z.enum([
  "weak_password",
  "cleartext_basic_auth",
  "xss_payload",
  "xss_reflected",
  "sqli_payload",
  "sql_error_leak",
  "path_traversal",
  "cmd_injection_or_ssrf",
  "sensitive_debug_path",
  "stack_trace_leak",
]);
export type SecuritySignalType = z.infer<typeof SecuritySignalTypeSchema>;

export const SecuritySignalSchema = z.object({
  signalType: SecuritySignalTypeSchema,
  direction: DirectionSchema,
  location: z.string().trim().min(1).max(256),
  sampleSnippet: z.string().max(256).default(""),
});
export type SecuritySignal = z.infer<typeof SecuritySignalSchema>;

export const RequestBodyPreviewSchema = z.object({
  kind: z.enum(["json", "form", "empty", "omitted"]),
  shape: z.string().max(4096).optional(),
});

export const MaskedRequestSchema = z.object({
  queryKeys: z.array(z.string().max(128)).max(200).default([]),
  headerKeys: z.array(z.string().max(128)).max(200).default([]),
  maskedQuery: z.string().max(2048).default(""),
  contentType: z.string().max(256).default(""),
  bodyPreview: RequestBodyPreviewSchema.optional(),
});
export type MaskedRequest = z.infer<typeof MaskedRequestSchema>;

export const EphemeralRawSchema = z.object({
  requestLine: z.string().max(8192).optional(),
  requestHeaders: z.record(z.string().max(256), z.string().max(16384)).optional(),
  queryString: z.string().max(16384).optional(),
  requestBody: z.string().max(1_048_576).optional(),
  responseStatus: z.number().int().min(0).max(999).optional(),
  responseHeaders: z.record(z.string().max(256), z.string().max(16384)).optional(),
  responseBody: z.string().max(1_048_576).optional(),
  requestSnippet: z.string().max(1_048_576).optional(),
  responseSnippet: z.string().max(1_048_576).optional(),
  truncated: z.boolean().optional(),
});
export type EphemeralRaw = z.infer<typeof EphemeralRawSchema>;

const duration=z.number().int().min(0).max(86400000);
const correlation=z.string().regex(/^[0-9a-f]{64}$/);
const target=z.object({ip:z.string().ip(),port:z.number().int().min(1).max(65535)}).strict();
export const requestPathSchema=z.object({
  requestKey:correlation.optional(),traceKey:correlation.optional(),durationMs:duration.optional(),
  target:target.optional(),attempts:z.array(target.extend({durationMs:duration.optional(),
    status:z.number().int().min(100).max(599).optional()})).max(8).optional(),partial:z.boolean().optional(),
}).strict();

export const IngestEventSchema = z.object({
  requestPath:requestPathSchema.optional(),
  capturePort:z.number().int().min(1).max(65535).optional(),
  packetRouteId:z.string().min(1).max(100).optional(),
  hasBusiness: z.boolean().optional(),
  hasPacket: z.boolean().optional(),
  sampleReady: z.boolean().optional(),
  passwordCheck: z.enum(["common","short","unflagged","unknown"]).optional(),
  occurredAt: z
    .string()
    .min(1)
    .refine((value) => !Number.isNaN(Date.parse(value)), {
      message: "occurredAt must be a valid ISO-8601 datetime string",
    }),
  host: z
    .string()
    .trim()
    .min(1)
    .max(255)
    .transform((value) => value.toLowerCase()),
  method: z
    .string()
    .trim()
    .min(1)
    .max(16)
    .transform((value) => value.toUpperCase()),
  rawPath: z.string().min(1).max(4096),
  normalizedPath: z.string().min(1).max(1024),
  statusCode: z.number().int().min(100).max(599),
  authType: AuthTypeSchema,
  sourceIp: z.string().trim().max(64).default(""),
  actorHash: z.string().trim().max(128).default(""),
  responseContentType: z.string().max(128).optional(),
  responseBytes: z.number().int().min(0).default(0),
  trafficFingerprint: z.string().regex(/^[a-f0-9]{32}$/).optional(),
  responseValueHashes: z.array(z.string().regex(/^[a-f0-9]{32}$/)).max(256).optional(),
  responseValuesIncomplete: z.boolean().optional(),
  responseDistinctPhoneCount: z.number().int().nonnegative().optional(),
  idTokenSample: z.string().trim().max(128).nullable().optional(),
  findings: z.array(IngestFindingSchema).max(500).default([]),
  securitySignals: z.array(SecuritySignalSchema).max(50).optional().default([]),
  attackRequestId: z.string().regex(/^[A-Za-z0-9_.:-]{1,128}$/).optional(),
  quality:z.object({
    peerIp:z.string().ip().optional(),forwarded:z.array(z.string().ip()).max(16).optional(),invalid:z.boolean().optional(),
    client:z.enum(["mini","wechat","scanner","bot","app","script","service","browser","probe","scheduled","other","absent"]).optional(),
    family:z.enum(["browser","scheduled","probe","service","other","absent"]),
  }).optional(),
  attackTrace: z.object({
    peerIp:z.string().max(64).optional(), targetIp:z.string().max(64).optional(),
    targetPort:z.number().int().min(1).max(65535).optional(),
    durationMs:z.number().finite().nonnegative().optional(),
    userAgent:z.string().max(1024).optional(), xff:z.string().max(1024).optional(),
    realIp:z.string().max(64).optional(), requestId:z.string().max(128).optional(),
    traceparent:z.string().max(128).optional(),
  }).optional(),
  traversalResponse: z.object({
    coverage: z.enum(["full", "missing", "truncated"]),
    fileDisclosed: z.boolean(),
  }).optional(),
  traversalAudit: z.array(z.enum(["gateway_denied", "unauthorized_read"])).max(2).optional(),
  maskedRequest: MaskedRequestSchema.default({
    queryKeys: [],
    headerKeys: [],
    maskedQuery: "",
    contentType: "",
  }),
  maskedResponseSnippet: z.string().max(4096).default(""),
  requestKeys: z.array(z.string().max(256)).max(500).default([]),
  responseKeys: z.array(z.string().max(256)).max(500).default([]),
  ephemeralRaw: EphemeralRawSchema.optional(),
  plaintextHttp: z.object({
    scope: z.enum(["loopback", "non_loopback"]),
    destinationPort: z.number().int().min(1).max(65535),
  }).optional(),
});
export type IngestEvent = z.infer<typeof IngestEventSchema>;

export const LogBatchSchema = z.object({
  streamId: z.string().regex(/^[0-9a-f]{32}$/),
  sequence: z.number().int().min(1).max(2_147_483_647),
}).strict();

export const IngestBatchRequestSchema = z.object({
  agentVersion: z.string().trim().max(64).optional(),
  mode: AgentModeSchema.optional(),
  logBatch: LogBatchSchema.optional(),
  events: z.array(IngestEventSchema).min(1).max(500),
});
export type IngestBatchRequest = z.infer<typeof IngestBatchRequestSchema>;

export function parseIngestBatch(payload: unknown): IngestBatchRequest {
  return IngestBatchRequestSchema.parse(payload);
}
