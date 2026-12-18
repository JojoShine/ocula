import { it,expect } from "vitest";
import { calendar,periodAt,reference,deviations,day,step,type History } from "../baseline-rules";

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
it("requires independent days per metric, excludes the current day and all isolated decisions",()=>{
  const hold:History[]= ["excluded","confirmed","watch","pending","blocked","frozen"].map(decision=>({...history[0],decision,values:{requests:9000}}));
  const r=reference([...history,...hold,{...history[0],at:new Date(at)}],at,{},30);
  expect(r).toMatchObject({days:3,windows:6,state:"initial",metrics:{requests:{median:20}}});
  expect(deviations({requests:110,errors:12,tx:6000000},r)).toHaveLength(3);
  expect(deviations({requests:95,errors:8},r)).toHaveLength(0);
  expect(reference(history,at,{frozen:at-2*day},30).windows).toBe(2);
  expect(reference(history,at,{since:at},30).windows).toBe(0);
  expect(reference(history,at+3600000,{},30).windows).toBe(0);
});

it("shows both required days and required windows for the selected metric",async()=>{
  const {learningProgress}=await import("../baseline-rules");
  expect(learningProgress(1,5,30)).toContain("2 个同类日期、1 个有效窗口");
  expect(learningProgress(3,6,30)).toContain("4 个同类日期、6 个有效窗口");
  expect(learningProgress(3,12,7)).toBe("已达稳定条件");
  expect(learningProgress(7,12,30)).toBe("已达稳定条件");
});
