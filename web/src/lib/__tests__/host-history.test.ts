import { describe, expect, it } from "vitest";
import { readings, transition } from "../host-history";

describe("host history", () => {
  it("preserves zero, derives percentages, and leaves incomplete readings missing", () => {
    expect(readings({cpuPct:0,memAvailable:20,memTotal:80,rootUsed:20,rootTotal:100,tcp:0}))
      .toMatchObject({cpu:0,memory:75,disk:20,tcp:0});
    expect(readings({memAvailable:100,memTotal:20}).memory).toBeUndefined();
    expect(readings({}).cpu).toBeUndefined();
  });
  const samples = (...values:(number|null)[]) => values.map((cpu,i)=>({at:new Date(300000-i*60000),cpu}));
  it("requires three consecutive high samples and a continuous window",()=>{
    expect(transition(samples(91,90,95),"cpu",90)).toBe("open");
    expect(transition(samples(91,90),"cpu",90)).toBeUndefined();
    expect(transition(samples(91,null,95),"cpu",90)).toBeUndefined();
    const gap=samples(91,90,95);
    gap[2].at=new Date(0);
    expect(transition(gap,"cpu",90)).toBeUndefined();
  });
  it("requires two good samples to recover, and never treats missing data as recovery",()=>{
    expect(transition(samples(0,89,90),"cpu",90)).toBe("recover");
    expect(transition(samples(0,null,91),"cpu",90)).toBeUndefined();
    expect(transition(samples(0,92,93),"cpu",90)).toBeUndefined();
  });
});
