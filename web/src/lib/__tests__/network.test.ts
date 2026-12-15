import { expect, it } from "vitest";
import { parseSamples, summarize } from "../network";

const t = Date.UTC(2026,11,16);
function row(seconds: number, rx: number, tx: number, boot="a", name="eth0", index=2) {
  return JSON.stringify([t + seconds * 1000, boot, name, index, rx, tx, seconds, 3, 0, 0]);
}
it("calculates rates over actual elapsed time and retains zero counts", () => {
  const data = parseSamples([row(0,10,20), row(30,3760,20), row(90,3760,7520), "["].join("\n"));
  const r = summarize(data,t,t+90000,1);
  expect(r.rx).toBe(3750);
  expect(r.tx).toBe(7500);
  expect(r.seconds).toBe(90);
  expect(r.drops).toBe(90);
  expect(r.latest?.txBps).toBe(1000);
  expect(r.latest?.rxBps).toBe(0);
  expect(r.points[0].txBps).toBeCloseTo(666.667,2);
});
it("does not treat gaps, reboots, replacements or counter resets as traffic", () => {
  for (const last of [row(181,300,300),row(60,300,300,"b"),row(60,300,300,"a","eth1"),row(60,300,300,"a","eth0",3),row(60,15,300)]) {
    const d = summarize(parseSamples(row(0,100,200)+"\n"+last), t, t+200000, 2);
    expect(d.latest).toBeNull();
    expect(d.seconds).toBe(0);
    expect(d.points[0].rxBps).toBeNull();
  }
});
it("splits intervals over bucket edges and does not extrapolate into missing periods", () => {
  const d = summarize(parseSamples([row(10,0,0),row(70,600,1200)].join("\n")), t+10000,t+130000, 4);
  expect(d.points.map(p=>p.rxBps)).toEqual([80,80,null,null]);
  expect(d.seconds).toBe(60);
});
