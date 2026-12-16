import { expect, it } from "vitest";
import type { Business, Resource } from "../business";
import { businessHealth, healthPage, summarizeTraffic, type VisitBucket } from "../business-health";

const system: Business = {
  id:"orders", name:"订单", importance:"一般", environment:"生产", owner:"", unit:"", accessUrl:null,
  rules:[], resources:[], apis:2, risks:0, alerts:0, state:"监控正常", total:1, success:1,
};
const endpoints = new Map(["a","b"].map(id=>[id,{
  businessId:"orders", host:"example.org", observedPort:443, method:"GET", normalizedPath:"/"+id,
}]));
function bucket(endpointId:string, index:number, known:number, failures:number): VisitBucket {
  return {endpointId,index,requests:known,known,failures};
}

it("aggregates assigned APIs by request count, keeps unknown status out of the denominator and ranks failing paths",()=>{
  const [row] = businessHealth([system],[],endpoints,[
    bucket("a",1,2000,4), bucket("a",0,1900,120), {...bucket("b",0,100,40),requests:130},
    bucket("unassigned",0,500,500),
  ]);
  expect(row.current).toMatchObject({requests:2030,known:2000,failures:160,rate:8});
  expect(row.previousRate).toBe(0.2);
  expect(row.state).toBe("5xx 异常");
  expect(row.abnormalWindows).toBe(1);
  expect(row.paths.map(p=>[p.normalizedPath,p.failures])).toEqual([["/a",120],["/b",40]]);
});

it("detects a two-point increase below the absolute threshold and breaks streaks at missing windows",()=>{
  const [row] = businessHealth([system],[],endpoints,[
    bucket("a",0,1000,40),bucket("a",1,1000,20),bucket("a",2,1000,0),bucket("a",4,100,50),
  ]);
  expect(row.abnormalWindows).toBe(2);
  expect(row.state).toBe("5xx 异常");
});
it("distinguishes absent, small, and healthy samples and requires five failures",()=>{
  for (const [samples,state,rate] of [
    [[], "数据不足",null],
    [[{...bucket("a",0,0,0),requests:100}], "数据不足",null],
    [[bucket("a",0,10,10)],"数据不足",100],
    [[bucket("a",0,50,4)],"监控正常",8],
    [[bucket("a",0,100,5)],"5xx 异常",5],
    [[bucket("a",0,200,5),bucket("a",1,10,0)],"监控正常",2.5],
  ] as const) {
    const [row] = businessHealth([system],[],endpoints,[...samples]);
    expect(row.state).toBe(state);
    expect(row.current.rate).toBe(rate);
  }
});
it("ranks anomalous traffic before resource issues, prioritizes core systems and preserves missing data",()=>{
  const systems = [system,{...system,id:"other",state:"资源异常"},{...system,id:"core",importance:"核心",state:"资源异常"},
    {...system,id:"risk",risks:2},{...system,id:"unknown"}];
  const rows = businessHealth(systems,[],endpoints,[bucket("a",0,100,8)]);
  expect(rows.map(r=>r.id)).toEqual(["orders","core","other","risk","unknown"]);
  expect(rows.map(r=>r.state)).toEqual(["5xx 异常","资源异常","资源异常","待处置风险","数据不足"]);
});
it("weights check latency by successful enabled HTTP checks only",()=>{
  const resources:Resource[] = ["HTTPS","HTTP","TCP","HTTP","HTTPS"].map((type,i)=>({
    key:String(i),name:"m",alerts:0,state:"正常",type,paused:i===3,success:i===0?3:1,successMs:i<2?300:900,
  }));
  const rows = businessHealth([{...system,resources:["0","1","2","3"],success:4,total:5},
    {...system,id:"empty",total:0,success:0}],resources,endpoints,[bucket("a",0,100,0)]);
  const row = rows.find(r=>r.id==="orders")!;
  const empty = rows.find(r=>r.id==="empty")!;
  expect(row.checkMs).toBe(150);
  expect(row.availability).toBe(80);
  expect(empty.checkMs).toBeNull();
  expect(empty.availability).toBeNull();
});

it("keeps the five largest failure sources and caps the continuous observation at one hour",()=>{
  const paths = new Map(Array.from({length:6},(_,i)=>[String(i),{
    businessId:"orders",host:"example.org",observedPort:443,method:"GET",normalizedPath:"/"+i,
  }]));
  const visits = Array.from({length:12},(_,i)=>bucket("0",i,100,5));
  for (let i=1;i<6;i++) visits.push(bucket(String(i),0,100,i+5));
  const [row] = businessHealth([system],[],paths,visits);
  expect(row.abnormalWindows).toBe(12);
  expect(row.current.failures).toBe(45);
  expect(row.paths.map(p=>p.failures)).toEqual([10,9,8,7,6]);
});

it("reports missing monitor coverage alongside traffic and keeps resource issues visible",()=>{
  const visits = [bucket("a",0,100,0)];
  const [missing] = businessHealth([{...system,state:"数据不足",success:0,total:0}],[],endpoints,visits);
  expect(missing.state).toBe("数据不足");
  const [failure] = businessHealth([{...system,state:"资源异常",alerts:1}],[],endpoints,[bucket("a",0,100,25)]);
  expect(failure).toMatchObject({state:"5xx 异常",resourceState:"资源异常",alerts:1});
});

it("weights the workbench 5xx rate by known responses across all businesses", () => {
  const rows = businessHealth([system, {...system, id: "billing", apis: 1}], [],
    new Map([...endpoints, ["c", {...endpoints.get("a")!, businessId: "billing"}]]),
    [bucket("a", 0, 100, 10), {...bucket("c", 0, 900, 0), requests: 1000}, bucket("a", 1, 500, 200)]);
  expect(summarizeTraffic(rows)).toMatchObject({requests: 1100, apis: 3, rate: 1});
  expect(summarizeTraffic([]).rate).toBeNull();
  expect(summarizeTraffic(businessHealth([system], [], endpoints, [
    {...bucket("a", 0, 0, 0), requests: 8},
  ])).rate).toBeNull();
});

it("explains missing observations separately from traffic with too few known statuses", () => {
  const state = (requests:number, known:number) => businessHealth([system], [], endpoints,
    [{...bucket("a",0,known,0), requests}])[0];
  expect(state(0,0).reasons).toEqual(["近 5 分钟未采集到实时请求"]);
  expect(state(28,0).reasons).toEqual(["请求缺少响应状态码"]);
  expect(state(70,35).reasons).toEqual(["有效状态码 35/50 条"]);
  expect(state(50,50)).toMatchObject({state:"监控正常",reasons:[]});
  const [missing] = businessHealth([{...system,state:"数据不足",resources:["m"]}],
    [{key:"m",type:"HTTPS",name:"demo",paused:true,state:"已暂停",alerts:0}], endpoints, [bucket("a",0,100,0)]);
  expect(missing.reasons).toEqual(["未启用 HTTP(S) 检查","关联资源已暂停"]);
});

it("paginates after applying health and owner filters while keeping global totals", () => {
  const systems = businessHealth([system, ...Array.from({length:12}, (_,i) => ({
    ...system, id:"demo"+i, owner:i<11?"alex":"sam",
  }))], [], endpoints, [bucket("a",0,80,6)]);
  const result = healthPage({at:1,systems}, 2, 10, "数据不足", "alex");
  expect(result.systems.map(row => row.id)).toEqual(["demo10"]);
  expect(result.counts).toMatchObject({"全部业务":13,"需处理":1,"数据不足":12});
  expect(result.pagination.total).toBe(11);
  expect(result.traffic).toMatchObject({requests:80,failures:6});
  expect(healthPage({at:1,systems}, 20, 10, "需处理", "").pagination.page).toBe(1);
});
