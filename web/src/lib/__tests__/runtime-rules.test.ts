import { expect, it, vi } from "vitest";
import { cacheByRevision, readRuntimeRules } from "../runtime-rules";
import type { Prisma } from "@prisma/client";

it("shares the current load, replaces it after a revision and retries failures", async () => {
  const load = vi.fn(async () => ({}));
  const get = cacheByRevision(load);
  const [a, b] = await Promise.all([get(1n), get(1n)]);
  expect(a).toBe(b);
  expect(await get(1n)).toBe(a);
  expect(load).toHaveBeenCalledTimes(1);
  expect(await get(2n)).not.toBe(a);
  load.mockRejectedValueOnce(new Error("DB"));
  await expect(get(3n)).rejects.toThrow("DB");
  await get(3n);
  expect(load).toHaveBeenCalledTimes(4);
});

it("requests only enabled realtime definitions and leaves disabled builtins alone", async () => {
  const findMany = vi.fn().mockResolvedValueOnce([]).mockResolvedValueOnce([{code:"BULK_SENSITIVE_EXPORT"}]);
  const upsert = vi.fn(async ({create}) => create);
  const snapshot = await readRuntimeRules({riskRule:{findMany, upsert}} as unknown as Prisma.TransactionClient);
  const query = findMany.mock.calls[0][0];
  expect(query.where.enabled).toBe(true);
  expect(query.select.description).toBeUndefined();
  expect(query.select.remediation).toBeUndefined();
  expect(snapshot.rules.has("BULK_SENSITIVE_EXPORT")).toBe(false);
  expect(snapshot.rules.has("ACTIVE_TLS_CERT_RISK")).toBe(false);
  expect(snapshot.rules.has("BEHAVIOR_RATE")).toBe(true);
});
