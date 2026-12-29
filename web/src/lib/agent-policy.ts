import { z } from "zod";

export const collectionPolicy = z.object({
  host: z.boolean(),
  security: z.boolean().optional(),
  windowsInventory:z.boolean().optional(),
  nginxErrors:z.boolean().optional(),dockerLogs:z.boolean().optional(),
  network: z.boolean(),
  logs: z.boolean(),
  discovery: z.boolean(),
}).strict();

export type CollectionPolicy = z.infer<typeof collectionPolicy>;

export function desiredPolicy(input: unknown): CollectionPolicy {
  if (input && typeof input==="object" && ("reporting" in input || "portRules" in input)) {
    const {reporting:_,portRules:__,...modules}=input as Record<string,unknown>;
    input=modules;
  }
  return collectionPolicy.safeParse(input).data ??
    { host: true, network: false, logs: true, discovery: true };
}

const port=z.number().int().min(1).max(65535);
const rules=z.object({portRules:z.record(z.string().regex(/^[1-9]\d{0,4}$/).refine(n=>Number(n)<=65535),z.boolean())});
export function portPolicy(input:unknown):{portRules?:Record<string,boolean>}{
  return rules.safeParse(input).data??{};
}

export const moduleStatus = z.object({
  applied: collectionPolicy,
  networkState: z.enum(["off", "starting", "running", "error"]),
  iface: z.string().max(256),
  ports: z.string().max(512),
  portInventory:z.object({active:z.array(port).max(65535),candidates:z.array(port).max(65535),auto:z.boolean()}).optional(),
  captured: z.number().int().nonnegative(),
});

export function acceptsLogs(mode: string) {
  return mode === "logs" || mode === "unified";
}

export function matchesMode(registered: string, reported?: string) {
  if (registered === "unified" || reported === "unified") return registered === reported;
  return !reported || (registered === "logs") === (reported === "logs");
}
