import { z } from "zod";

export const logSourcePath = z.string().trim().min(1).max(4096)
  .refine((value) => value.startsWith("/") && !/[\u0000-\u001f\u007f-\u009f]/u.test(value), "请输入目标机上的绝对路径");

const agentId = z.string().trim().min(1).max(128);
const fieldName = z.string().trim().min(1).max(80);
const logCollectionOptions = z.object({
  host: z.string().trim().min(1).max(255).optional(),
  startAtEnd: z.boolean().default(true),
  nginxFormat: z.string().trim().min(1).max(2048).optional(),
  jsonFields: z.object({
    timestamp: fieldName.optional(), method: fieldName.optional(), path: fieldName.optional(),
    request: fieldName.optional(), host: fieldName.optional(), status: fieldName.optional(), bytes: fieldName.optional(),
  }).strict().optional(),
}).strict();
export const logCollection = logCollectionOptions.extend({ path: logSourcePath });
export type LogCollection = z.infer<typeof logCollection>;

export const logCollectionCommand = z.discriminatedUnion("action", [
  z.object({ agentId, action: z.literal("start"), requestId: z.string().uuid() }).strict(),
  z.object({ agentId, action: z.literal("stop") }).strict(),
]);

export const logSourceRequest = z.discriminatedUnion("action", [
  z.object({ agentId, action: z.literal("discover") }).strict(),
  z.object({ agentId, action: z.literal("verify"), path: logSourcePath, source: logCollectionOptions.optional() }).strict(),
]);

export const logSourceQuery = z.object({ agentId, requestId: z.string().uuid() });

const candidate = z.object({
  path: logSourcePath,
  source: z.enum(["nginx_config", "common_path"]),
  modifiedAt: z.string().datetime(),
}).strict();

const verification = z.object({
  status: z.enum(["verified", "mixed", "unsupported", "empty", "missing", "not_regular", "unreadable", "invalid_path"]),
  format: z.enum(["combined", "json", "nginx", "haian_dedicated"]).optional(),
  modifiedAt: z.string().datetime().optional(),
  sampledLines: z.number().int().min(0).max(20),
  matchedLines: z.number().int().min(0).max(20),
}).strict();

export const logSourceResult = z.discriminatedUnion("action", [
  z.object({
    id: z.string().uuid(), action: z.literal("discover"), candidates: z.array(candidate).max(40).default([]),
  }).strict(),
  z.object({ id: z.string().uuid(), action: z.literal("verify"), verification }).strict(),
]);

export type LogSourceCandidate = z.infer<typeof candidate>;
export type LogSourceVerification = z.infer<typeof verification>;
export type LogSourceResult = z.infer<typeof logSourceResult>;

export function supportsLogSources(stats: unknown): boolean {
  return typeof stats === "object" && stats !== null && "logSources" in stats && stats.logSources === true;
}
