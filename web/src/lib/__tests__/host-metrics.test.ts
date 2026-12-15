import { expect, it } from "vitest";
import { hostSnapshot, usage, stampHost, freshHost } from "../host-metrics";

it("handles older and malformed heartbeats", () => {
  expect(hostSnapshot({ queued: 1 })).toBeNull();
  expect(hostSnapshot({ host: { values: { cpuPct: "50" } } })).toBeNull();
  expect(hostSnapshot({ host: { values: { cpuPct: 104 } } })).toBeNull();
});
it("distinguishes missing counters and zero, and computes usage only from valid pairs", () => {
  const host = hostSnapshot({ host: { interface: "eth0", disk: "vda", values: { tcp: 0 } } });
  expect(host?.values.tcp).toBe(0);
  expect(host?.values.rxBps).toBeUndefined();
  expect(usage(80, 100)).toBe(80);
  expect(usage(undefined, 100)).toBeUndefined();
  expect(usage(0, 0)).toBeUndefined();
  expect(usage(120, 100)).toBeUndefined();
});

it("uses the server receipt of a metrics heartbeat independently of API traffic", () => {
  const now = 1800000000000;
  const stats = { host: { disk: "vda", interface: "eth0", values: { cpuPct: 30 } }, hostReceivedAt: 1 };
  const stamped = stampHost(stats, now);
  expect(stamped?.hostReceivedAt).toBe(now);
  expect(stampHost({ queued: 0 }, now)).toEqual({ queued: 0 });
  expect(freshHost(stamped?.hostReceivedAt, now + 30000)).toBe(true);
  expect(freshHost(stamped?.hostReceivedAt, now + 121000)).toBe(false);
  expect(freshHost(undefined, now)).toBe(false);
});
