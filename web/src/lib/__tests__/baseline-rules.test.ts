import { it,expect } from "vitest";
import { calendar,periodAt,reference,learningProgress,nextStage,deviations,day,step,type History } from "../baseline-rules";

const at=Date.parse("2026-12-18T10:00:00+08:00");
const history=Array.from({length:3},(_,i)=>[0,1].map(j=>({at:new Date(at-(i+1)*day+j*step),decision:"ready",
  values:{requests:20,errors:1,tx:0},features:["peer"]}))).flat();
it("uses local holidays, makeup workdays, night shifts and activity expiry",()=>{
  expect(calendar(Date.parse("2026-09-20T03:00Z"))).toBe("工作日");
  expect(calendar(Date.parse("2027-02-04T16:00Z"))).toBe("节假日");
  expect(periodAt(at,{start:21,end:6})).toContain("非工作时段");
  expect(periodAt(at-6*3600000,{start:21,end:6})).toContain("业务时段");
  const c={mode:"activity" as const,name:"测试",from:at,until:at+day};
  expect(periodAt(at,c)).toContain("活动");
  expect(periodAt(at+day,c)).not.toContain("活动");
  expect(reference(history,at,c,30).windows).toBe(0);
});
it("requires independent days for exact periods and excludes isolated decisions",()=>{
  const hold:History[]= ["excluded","confirmed","watch","pending","blocked","frozen"].map(decision=>({...history[0],decision,values:{requests:9000}}));
  const r=reference([...history,...hold,{...history[0],at:new Date(at)}],at,{},30);
  expect(r).toMatchObject({days:3,windows:6,state:"initial",metrics:{requests:{median:20}}});
  expect(deviations({requests:110,errors:12,tx:6000000},r)).toHaveLength(3);
  expect(deviations({requests:95,errors:8},r)).toHaveLength(0);
  expect(reference(history,at,{frozen:at-2*day},30).windows).toBe(2);
  expect(reference(history,at,{since:at},30).windows).toBe(0);
  expect(reference(history,at+3600000,{},30)).toMatchObject({windows:6,basis:"band"});
});

const prior=(when:number,count:number):History[]=>Array.from({length:count},(_,i)=>({
  at:new Date(when-(i+1)*step),decision:"ready",values:{requests:20},features:[],
}));
it("starts conservative spike detection after six completed windows, without using the current one",()=>{
  const rows=prior(at,6);
  const early=reference(rows,at,{},30);
  expect(early).toMatchObject({state:"observe",basis:"recent",confidence:"low",eligible:6,elapsed:6*step});
  expect(deviations({requests:110},early)).toHaveLength(0);
  expect(deviations({requests:200},early)).toHaveLength(1);
  expect(reference(rows.slice(0,5),at,{},30).state).toBe("learning");
  expect(reference(rows,at,{since:at-2*step},30).eligible).toBe(2);
  expect(reference(rows,at,{frozen:at-2*step},30).eligible).toBe(4);
  expect(deviations({requests:300},reference(rows.slice(0,5),at,{},30))).toEqual([]);
});
it("falls back on weekends, then prefers precise periods and separates progress from confidence",()=>{
  const sunday=Date.parse("2026-12-20T10:00:00+08:00");
  const rows=(days:number[])=>days.flatMap(i=>prior(sunday-i*day+3*step,6));
  expect(reference(rows([1,2]),sunday,{},30)).toMatchObject({state:"basic",basis:"recent",eligible:12});
  expect(reference(rows([1,2,3]),sunday,{},30)).toMatchObject({state:"initial",confidence:"low"});
  const stable=reference(rows([1,7,8]),sunday,{},30);
  expect(stable).toMatchObject({state:"stable",basis:"hour",confidence:"high",eligible:18,windows:9});
  expect(reference(rows([1,7,8]),sunday,{start:8,end:17},30)).toMatchObject({basis:"band",windows:18});
  expect(reference(rows(Array.from({length:30},(_,i)=>i+1)),sunday,{},30).state).toBe("mature");
});
it("keeps excluded, activity and unverified observation windows out of the normal fallback",()=>{
  const rows=prior(at,8);
  expect(reference(rows.map(h=>({...h,decision:"blocked"})),at,{},30).eligible).toBe(0);
  const current={mode:"activity" as const,name:"促销",from:at-2*step,until:at+day};
  expect(reference(rows,at,current,30).eligible).toBe(2);
  const mixed=rows.map((r,i)=>i?{...r,values:{...r.values,tx:1}}:r);
  expect(deviations({tx:1e8},reference(mixed.slice(0,6),at,{},30))).toEqual([]);
});

it("explains sparse, observation-only and historical samples without inventing progress",()=>{
  const recent=reference(prior(at,6),at,{},30);
  expect(learningProgress(recent)).toContain("30 分钟 · 6 个有效窗口");
  expect(nextStage(recent)).toContain("24 小时");
  expect(nextStage({...recent,observationOnly:true})).toContain("核实");
  expect(nextStage(reference(prior(at-day*9,6),at,{},30))).toContain("3 个有效日");
  expect(learningProgress({windows:2,days:1})).toContain("历史同期");
});

it("does not escalate one or two failures on tiny traffic alone, without hiding other deviations",()=>{
  const ref=reference(history,at,{},30);
  expect(deviations({requests:1,errors:100},ref)).toEqual([]);
  expect(deviations({requests:4,errors:50,tx:6000000},ref)).toHaveLength(1);
  expect(deviations({requests:3,errors:100},ref)).toHaveLength(1);
  expect(deviations({requests:10,errors:20},ref)).toHaveLength(1);
});

it("separates quarantined volume bias from independent signals and normal pending spikes",()=>{
  const ref=reference(history,at,{},30);
  const coverage={admitted:1,total:70,days:7,isolated:69};
  const current={requests:200,errors:25,tx:8000000};
  expect(deviations(current,{...ref,coverage})).toEqual([
    expect.stringContaining("错误率"),expect.stringContaining("发出"),
  ]);
  expect(deviations(current,{...ref,coverage:{...coverage,isolated:0}})).toHaveLength(3);
  expect(deviations(current,{...ref,coverage:{...coverage,admitted:35,isolated:35}})).toHaveLength(3);
});

it("bounds a single volume outlier even when the median absolute deviation is zero",()=>{
  for(const counts of [[10,10,10,10,10,5000],[9,10,10,11,12,5000]]){
    const r=reference(prior(at,6).map((h,i)=>({...h,values:{requests:counts[i]}})),at,{},30);
    expect(r.metrics.requests.high).toBeLessThan(20);
    expect(deviations({requests:400},r)).toHaveLength(1);
  }
});
