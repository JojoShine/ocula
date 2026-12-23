import { z } from "zod";
import { systemId } from "./host-metrics";

const tag = z.string().trim().min(1).max(32).regex(/^[^,，\x00-\x1f\x7f]+$/);
export const hostTags = z.array(tag).max(12).transform(tags => [...new Set(tags)]);

const cores = z.string().regex(/^\d+$/).transform(Number).pipe(z.number().int().min(1).max(1048576)).optional();
const memory = z.string().regex(/^\d+(\.\d)?$/).transform(Number).pipe(z.number().max(8388607)).optional();

export const hostFilters = z.object({
  q: z.string().trim().max(253).regex(/^[^\x00-\x1f\x7f]*$/).optional(),
  os: systemId.optional(),
  tag: tag.optional(),
  untagged: z.literal("1").optional(),
  minCores: cores, maxCores: cores, minMemory: memory, maxMemory: memory,
}).refine(f => !(f.tag && f.untagged) &&
  (f.minCores === undefined || f.maxCores === undefined || f.minCores <= f.maxCores) &&
  (f.minMemory === undefined || f.maxMemory === undefined || f.minMemory <= f.maxMemory));
