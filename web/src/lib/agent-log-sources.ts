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
    requestId:fieldName.optional(),traceparent:fieldName.optional(),upstream:fieldName.optional(),
    upstreamStatus:fieldName.optional(),upstreamTime:fieldName.optional(),requestTime:fieldName.optional(),
    timestamp: fieldName.optional(), method: fieldName.optional(), path: fieldName.optional(),
    request: fieldName.optional(), host: fieldName.optional(), status: fieldName.optional(), bytes: fieldName.optional(),
  }).strict().optional(),
}).strict();
export const logCollection = logCollectionOptions.extend({ path: logSourcePath });
export type LogCollection = z.infer<typeof logCollection>;

export const logCollectionCommand = z.discriminatedUnion("action", [
  z.object({ agentId, action: z.literal("add"), requestId: z.string().uuid() }).strict(),
  z.object({ agentId, action: z.literal("remove"), path: logSourcePath }).strict(),
  z.object({ agentId, action: z.literal("ack"), at: z.number().int().positive() }).strict(),
  z.object({ agentId, action: z.literal("start"), requestId: z.string().uuid() }).strict(),
  z.object({ agentId, action: z.literal("stop") }).strict(),
]);

export const logSourceRequest = z.discriminatedUnion("action", [
  z.object({ agentId, action: z.literal("discover") }).strict(),
  z.object({ agentId, action: z.literal("verify"), path: logSourcePath, source: logCollectionOptions.optional() }).strict(),
]);

export const logSourceQuery = z.object({ agentId, requestId: z.string().uuid() });

const verification = z.object({
  status: z.enum(["verified", "mixed", "unsupported", "empty", "missing", "not_regular", "unreadable", "invalid_path"]),
  format: z.enum(["iis", "combined", "json", "nginx", "haian_dedicated"]).optional(),
  modifiedAt: z.string().datetime().optional(),
  sampledLines: z.number().int().min(0).max(20),
  matchedLines: z.number().int().min(0).max(20),
}).strict();

const port = z.number().int().min(1).max(65535);
export const service = z.object({
  service: z.enum(["iis","nginx","openresty","apache","tomcat","spring_boot","node","java"]),
  port: port.optional(),
}).strict();

export const candidate = service.partial().extend({
  path: logSourcePath,
  source: z.enum(["nginx_config", "common_path","apache_config","tomcat_config","application_config","process"]),
  modifiedAt: z.string().datetime(),
  verification: verification.optional(),
  host: z.string().max(255).regex(/^[a-zA-Z0-9.:\[\]-]+$/).optional(),
  size: z.number().int().nonnegative().safe().optional(),
  writing: z.boolean().optional(),
  mounted: z.boolean().optional(),
}).strict();

export const serviceNames = {
  iis:"IIS", nginx:"Nginx", openresty:"OpenResty", apache:"Apache", tomcat:"Tomcat", spring_boot:"Spring Boot", node:"Node.js", java:"Java",
};
export const sourceNames = {
  nginx_config:"Nginx 配置", common_path:"常见路径", apache_config:"Apache 配置", tomcat_config:"Tomcat 配置",
  application_config:"应用配置", process:"进程文件",
};

export function collections(value:unknown) {
  const parsed=z.array(logCollection).max(8).safeParse(Array.isArray(value)?value:[value]);
  return parsed.success ? parsed.data : [];
}

export function supportsSmartLogs(stats:unknown) {
  return typeof stats==="object" && stats!==null && "smartLogs" in stats && stats.smartLogs===true;
}

export const logSourceResult = z.discriminatedUnion("action", [
  z.object({
    id: z.string().uuid(), action: z.literal("discover"), services: z.array(service).max(48).optional(), candidates: z.array(candidate).max(40).default([]),
  }).strict(),
  z.object({ id: z.string().uuid(), action: z.literal("verify"), verification }).strict(),
]);

export type LogSourceCandidate = z.infer<typeof candidate>;
export type LogSourceVerification = z.infer<typeof verification>;
export type LogSourceResult = z.infer<typeof logSourceResult>;

export function supportsLogSources(stats: unknown): boolean {
  return typeof stats === "object" && stats !== null && "logSources" in stats && stats.logSources === true;
}

export const sourceStats=z.object({
  path:z.string(),state:z.string(),confirmedLines:z.number().optional(),skippedLines:z.number().optional(),parseFailures:z.number().optional(),oversizedLines:z.number().optional(),retries:z.number().optional(),
});
export const COLLECTION_STATUS: Record<string, string> = {
  waiting_file: "等待日志文件", starting: "正在启动", collecting: "采集中",
  retrying: "上报失败，正在重试", gap: "无法找到续读位置，采集已暂停",
  error: "采集暂停，请查看 Agent 服务日志",
};
