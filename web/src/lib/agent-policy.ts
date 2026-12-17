import { z } from "zod";

export const collectionPolicy = z.object({
  host: z.boolean(),
  network: z.boolean(),
  logs: z.boolean(),
  discovery: z.boolean(),
}).strict();

export type CollectionPolicy = z.infer<typeof collectionPolicy>;

export function desiredPolicy(input: unknown): CollectionPolicy {
  if (input && typeof input==="object" && "reporting" in input) {
    const {reporting:_,...modules}=input;
    input=modules;
  }
  return collectionPolicy.safeParse(input).data ??
    { host: true, network: false, logs: true, discovery: true };
}

export const moduleStatus = z.object({
  applied: collectionPolicy,
  networkState: z.enum(["off", "starting", "running", "error"]),
  iface: z.string().max(256),
  ports: z.string().max(512),
  captured: z.number().int().nonnegative(),
});

export function acceptsLogs(mode: string) {
  return mode === "logs" || mode === "unified";
}

export function matchesMode(registered: string, reported?: string) {
  if (registered === "unified" || reported === "unified") return registered === reported;
  return !reported || (registered === "logs") === (reported === "logs");
}
