import { describe, expect, it } from "vitest";
import { baseline, analyze } from "../behavior-rules";

const counts = { requests: 101, actor: 101, ip: 80, distinct: 100, anonymous: 4, dormant: false, mature: true };
describe("behavior rules", () => {
  it("does not treat missing capture days as zero or mix weekdays and weekends", () => {
    const monday = Date.parse("2026-12-14T00:05:00+08:00");
    const samples = [500, 500, 20, 18, 22, 0, 0, 0, 0, 100];
    expect(baseline(monday, samples)).toEqual({median:20, samples:3, days:7});
    expect(baseline(monday, samples.slice(0,4))).toBeNull();
    samples[4] = 0;
    expect(baseline(monday, samples)?.days).toBe(30);
  });
  it("observes cold starts but still detects distinct sensitive reads", () => {
    expect(analyze({...counts, mature:false}, null)).toHaveLength(0);
    expect(analyze({...counts, mature:false, distinct:101}, null).map(x=>x.code)).toEqual(["BEHAVIOR_DISTINCT"]);
  });
  it("checks strict floors, inclusive ratio and escalates anonymous returns", () => {
    const ref = {median:21,samples:4,days:7};
    expect(analyze({...counts, requests:100, actor:100}, ref)).toHaveLength(0);
    expect(analyze({...counts, requests:105}, ref).map(x=>x.code)).toEqual(["BEHAVIOR_SURGE","BEHAVIOR_RATE"]);
    expect(analyze({...counts, requests:105, anonymous:5,actor:0,ip:105}, ref).map(x=>x.code)).toEqual(["BEHAVIOR_ANON","BEHAVIOR_RATE"]);
    expect(analyze({...counts,requests:20,dormant:true,actor:1}, null).map(x=>x.code)).toEqual(["BEHAVIOR_DORMANT"]);
  });
});
