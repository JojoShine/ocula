import {expect,it} from "vitest";
import {operation, dependencies, compareVersions, networkSummary, recommendations, type CallEdge} from "../diagnosis";

const at=Date.parse("2026-12-16T00:10:00Z");
const call={kind:"call",businessId:"b",callerId:"a",at:new Date(at).toISOString(),version:"v2",requests:100,failures:10,monitorIds:["m"]};
it("rejects self calls, impossible counts, duplicate hops, raw payloads and invalid times",()=>{
  expect(operation.safeParse(call).success).toBe(true);
  for(const patch of [{callerId:"b"},{requests:0},{failures:101},{monitorIds:["m","m"]},{version:"v2?token=x"},{at:"yesterday"},{raw:"payload"}]){
    expect(operation.safeParse({...call,...patch}).success).toBe(false);
  }
});

const edge=(callerId:string,businessId:string):CallEdge=>({callerId,businessId,requests:200,failures:0,monitorIds:[]});
it("walks directional upstream and downstream paths once through cycles, isolating unrelated systems",()=>{
  const links=[edge("a","b"),edge("b","c"),edge("c","d"),edge("d","c"),edge("x","y")];
  expect(dependencies(links,"b")).toEqual({upstream:["a"],downstream:["c","d"]});
});

const versions=[{version:"v2",requests:100,failures:15},{version:"v1",requests:900,failures:2}].map(s=>({...s,callerId:"a",source:"agent:1"}));
it("requires both version cohorts and an elevated failure rate before prioritizing a release",()=>{
  expect(compareVersions(versions,"v2")).toBe(true);
  expect(compareVersions(versions,"v1")).toBe(false);
  expect(compareVersions(versions.slice(0,1),"v2")).toBe(false);
  expect(compareVersions([...versions.slice(0,1),{...versions[1],version:"",failures:0}],"v2")).toBe(false);
  expect(compareVersions([{...versions[0],requests:15},versions[1]],"v2")).toBe(false);
});

const samples=Array.from({length:10},(_,i)=>({at:at-i*60000,rx:10000,tx:i<5?400000:10000,loss:false}));
it("distinguishes bandwidth growth, link failures, stale samples and unobserved paths",()=>{
  expect(networkSummary(samples,at)).toMatchObject({state:"流量上升",beforeTx:10000,tx:400000});
  expect(networkSummary(samples.slice(0,4),at).state).toBe("未知");
  expect(networkSummary([],at).state).toBe("未知");
  expect(networkSummary(samples,at+300000).state).toBe("未知");
  expect(networkSummary(samples.map((s,i)=>({...s,loss:i<2})),at).state).toBe("检查异常");
  expect(networkSummary(samples.map(s=>({...s,tx:10000})),at).state).toBe("未见明显变化");
});

it("does not infer a leak from a traffic increase, or a release fault from timing alone",()=>{
  const advice=recommendations({network:[{name:"edge",state:"流量上升"}],version:null,changes:1,
    downstream:[],busy:[],riskCodes:[],traffic:true,sensitiveGrowth:false});
  expect(advice.join(" ")).not.toMatch(/泄露|优先核查版本/);
  expect(advice.join(" ")).toContain("版本样本");
});

it("does not compare different clients or collectors as if they were the same rollout",()=>{
  const old={...versions[1],callerId:"a",source:"agent:1"};
  const recent={...versions[0],callerId:"a",source:"agent:1"};
  expect(compareVersions([recent,old],"v2")).toBe(true);
  expect(compareVersions([recent,{...old,callerId:"b"}],"v2")).toBe(false);
  expect(compareVersions([recent,{...old,source:"agent:2"}],"v2")).toBe(false);
});

it("distinguishes an error page from stack frames and keeps other rule families separate",()=>{
  const input={network:[],version:null,changes:0,downstream:[],busy:[],traffic:false,sensitiveGrowth:false};
  const stack=recommendations({...input,riskCodes:["STACK_TRACE_LEAK","STACK_TRACE_LEAK"]});
  expect(stack).toHaveLength(1);
  expect(stack[0]).toMatch(/调用栈帧.*405/);
  expect(stack[0]).not.toMatch(/敏感读取|网络观测/);
  const mixed=recommendations({...input,riskCodes:["SECRET_KEY_RESPONSE_LEAK","BULK_SENSITIVE_EXPORT","EXT_FEED_CRS_1"]});
  expect(mixed.join(" ")).toMatch(/凭据.*敏感读取.*第三方告警/);
});
