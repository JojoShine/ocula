import { expect, it } from "vitest";
import { hostSnapshot, usage, stampHost, freshHost, systemLabel } from "../host-metrics";

it("shows the reported distribution and running kernel without inferring a service pack",()=>{
  const host={interface:"",disk:"",values:{cores:4},osId:"ubuntu",osName:"Ubuntu 22.04.5 LTS",osVersion:"22.04",kernel:"5.15.0-130-generic"};
  expect(hostSnapshot({host})).toMatchObject(host);
  expect(systemLabel(host)).toBe("Ubuntu 22.04.5 LTS");
  expect(systemLabel({osId:"kylin",osName:"Kylin Linux Advanced Server V10 (Halberd)"})).toBe("银河麒麟 V10");
  expect(systemLabel({osId:"kylinos",osName:"Kylin V10 SP3"})).toBe("银河麒麟 V10 SP3");
  expect(systemLabel({osId:"centos",osName:"CentOS Linux",osVersion:"7"})).toBe("CentOS Linux 7");
  expect(hostSnapshot({host:{...host,osId:"../bad",kernel:"bad\nvalue"}})).toMatchObject({values:{cores:4},osId:undefined,kernel:undefined});
  expect(systemLabel({})).toBe("系统未识别");
});

it("accepts local mount capacities and keeps host readings if the optional list is invalid", () => {
  const host = {interface:"",disk:"",values:{cores:8},mounts:[{path:"/data",total:2 ** 40}]};
  expect(hostSnapshot({host})?.mounts).toEqual(host.mounts);
  const invalid = hostSnapshot({host:{...host,mounts:[{path:"/",total:-1}]}});
  expect(invalid?.mounts).toBeUndefined();
  expect(invalid?.values.cores).toBe(8);
});

it("keeps zero usage and distinguishes reserved blocks from user-available space", () => {
  const mounts = [
    {path:"/empty",total:100,used:0,available:95},
    {path:"/full",total:100,used:98,available:0},
    {path:"/invalid",total:100,used:90,available:25},
    {path:"/old",total:250},
  ];
  const host = hostSnapshot({host:{interface:"",disk:"",values:{},mounts}});
  expect(host?.mounts).toEqual([mounts[0],mounts[1],{path:"/invalid",total:100},mounts[3]]);
});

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
