import { z } from "zod";
import type { IngestEvent, IngestFinding } from "./protocol";

export const DISTINCT_LIMIT = 100;
export const BULK_MIN = 20;
export function mobileNumber(value:unknown) {
  if (typeof value!=="string" && typeof value!=="number") return;
  return /^(?:\+?86[- ]?)?(1[3-9]\d{9})$/.exec(String(value))?.[1];
}
export const isBulkRule = (code:string) => code === "BEHAVIOR_DISTINCT" || code === "BULK_SENSITIVE_EXPORT";

const count = z.number().int().positive().safe();
export const phoneStatsSchema = z.object({
  hits:count, distinct:count.optional(), paths:z.array(z.string().min(1).max(512)).min(1).max(500),
}).refine(s => s.distinct === undefined || s.distinct <= s.hits);
export type PhoneStats = z.infer<typeof phoneStatsSchema> & { inferred?: { total:number; other:number } };

export function responsePhones(event:Pick<IngestEvent,"findings"|"responseDistinctPhoneCount">, fields:IngestFinding[]) {
  const phone = (f:IngestFinding) => f.direction === "response_body" && f.dataType === "cn_phone";
  const matched = fields.filter(phone);
  if (!matched.length) return;
  const hits = matched.reduce((sum,f)=>sum+f.matchedCount,0);
  const distinct = event.responseDistinctPhoneCount;
  // A response-wide count cannot be attributed to a subset after field exclusions.
  const complete = hits === event.findings.filter(phone).reduce((sum,f)=>sum+f.matchedCount,0);
  return {hits,paths:[...new Set(matched.map(f=>f.jsonPath))],
    ...(complete && distinct && distinct<=hits ? {distinct} : {})};
}

export type HistoricalCounts = {
  total:number; other:number; bulk:number; digests:number; refs:unknown; otherPath:string;
};
const ref = z.object({dataType:z.string(),direction:z.literal("response_body"),jsonPath:z.string().min(1).max(512)});
export function inferPhones(row:HistoricalCounts):PhoneStats|undefined {
  // In distinctResponseCount only the phone counter can exceed the digest count.
  const refs = z.array(ref).length(2).safeParse(row.refs);
  if (!refs.success || row.digests !== 256 || row.bulk <= row.digests || row.other <= 0) return;
  const phone = refs.data.find(f=>f.dataType==="cn_phone");
  const other = refs.data.find(f=>f.dataType==="aliyun_ak" && f.jsonPath===row.otherPath);
  const hits = row.total-row.other;
  if (!phone || !other || phone.jsonPath===other.jsonPath || hits < row.bulk) return;
  return {hits,distinct:row.bulk,paths:[phone.jsonPath],inferred:{total:row.total,other:row.other}};
}
