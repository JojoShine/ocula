import { expect, it } from "vitest";
import type { Business, Resource } from "../business";
import { businessHealth, healthPage, hourlyTraffic, summarizeTraffic, type VisitBucket } from "../business-health";

const system: Business = {
  id:"orders", name:"订单", importance:"一般", environment:"生产", owner:"", unit:"", accessUrl:null,
  rules:[], resources:[], apis:2, risks:0, alerts:0, state:"正常", total:0, success:0,
  collectors:[{key:"agent:a",name:"A",source:"入口映射",state:"正常",reason:"采集中"}],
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
  expect(row.state).toBe("运行异常");
  expect(row.abnormalWindows).toBe(1);
  expect(row.paths.map(p=>[p.normalizedPath,p.failures])).toEqual([["/a",120],["/b",40]]);
});

it("detects a two-point increase below the absolute threshold and breaks streaks at missing windows",()=>{
  const [row] = businessHealth([system],[],endpoints,[
    bucket("a",0,1000,40),bucket("a",1,1000,20),bucket("a",2,1000,0),bucket("a",4,100,50),
  ]);
  expect(row.abnormalWindows).toBe(2);
  expect(row.state).toBe("运行异常");
});
it("distinguishes absent, small, and healthy samples and requires five failures",()=>{
  for (const [samples,state,rate] of [
    [[], "业务空闲",null],
    [[{...bucket("a",0,0,0),requests:100}], "监控不完整",null],
    [[bucket("a",0,10,10)],"监控不完整",100],
    [[bucket("a",0,50,4)],"运行正常",8],
    [[bucket("a",0,100,5)],"运行异常",5],
    [[bucket("a",0,200,5),bucket("a",1,10,0)],"运行正常",2.5],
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
  expect(rows.map(r=>r.state)).toEqual(["运行异常","运行异常","运行异常","业务空闲","业务空闲"]);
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

it("uses valid passive responses without requiring an active check and retains resource gaps",()=>{
  const visits = [bucket("a",0,100,0)];
  const [normal] = businessHealth([system],[],endpoints,visits);
  expect(normal).toMatchObject({state:"运行正常",passive:true,activeChecks:0,availability:null,checkMs:null,reasons:[]});
  const [missing] = businessHealth([{...system,state:"监控不完整",resources:["missing"]}],[],endpoints,visits);
  expect(missing.state).toBe("监控不完整");
  const [failure] = businessHealth([{...system,state:"资源异常",alerts:1}],[],endpoints,[bucket("a",0,100,25)]);
  expect(failure).toMatchObject({state:"运行异常",resourceState:"资源异常",alerts:1});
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
  expect(state(0,0)).toMatchObject({state:"业务空闲",reasons:["采集链路正常，近 5 分钟未观测到已关联 API 请求"]});
  expect(state(28,0).state).toBe("监控不完整");
  expect(state(70,35)).toMatchObject({state:"运行正常",reasons:[]});
  expect(state(50,50)).toMatchObject({state:"运行正常",reasons:[]});
  const [paused] = businessHealth([{...system,resources:["m"]}],
    [{key:"m",type:"HTTPS",name:"demo",paused:true,state:"已暂停",alerts:0}], endpoints, [bucket("a",0,100,0)]);
  expect(paused).toMatchObject({state:"运行正常",activeChecks:0,reasons:[]});
});

it("paginates after applying health and owner filters while keeping global totals", () => {
  const systems = businessHealth([system, ...Array.from({length:12}, (_,i) => ({
    ...system, id:"demo"+i, owner:i<11?"alex":"sam",
  }))], [], endpoints, [bucket("a",0,80,6)]);
  const result = healthPage({at:1,systems}, 2, 10, "业务空闲", "alex");
  expect(result.systems.map(row => row.id)).toEqual(["demo10"]);
  expect(result.counts).toMatchObject({"全部业务":13,"需处理":1,"业务空闲":12});
  expect(result.pagination.total).toBe(11);
  expect(result.traffic).toMatchObject({requests:80,failures:6});
  expect(healthPage({at:1,systems}, 20, 10, "需处理", "").pagination.page).toBe(1);
});

it("keeps low traffic separate from monitoring gaps and pending security work", () => {
  const rows = businessHealth([
    {...system, risks:1}, {...system,id:"http-only",apis:0,resources:["entry"],collectors:[]},
    {...system,id:"no-check",collectors:[]},
  ],[{key:"entry",name:"A",type:"HTTPS",state:"正常",alerts:0}],endpoints,[bucket("a",0,1,0)]);
  expect(rows.find(r=>r.id==="orders")).toMatchObject({state:"运行正常",risks:1});
  expect(rows.find(r=>r.id==="http-only")?.state).toBe("运行正常");
  expect(rows.find(r=>r.id==="no-check")?.reasons).toContain("未启用 HTTP(S) 检查");
  const page=healthPage({at:1,systems:rows},1,10,"需处理","");
  expect(page.coverage).toEqual({active:1,passive:1});
  expect(page.systems.map(r=>r.id)).toEqual(["orders"]);
  expect(page.counts).toMatchObject({"运行正常":2,"业务空闲":0,"监控不完整":1,"需处理":1});
});

it("requires sustained failure of every enabled web check before reporting an outage",()=>{
  const failed:Resource={key:"entry",name:"入口",type:"HTTPS",state:"异常",alerts:1,confirmedDown:true};
  const status=(resources:Resource[])=>businessHealth([
    {...system,state:"资源异常",resources:resources.map(r=>r.key)},
  ],resources,endpoints,[])[0].state;
  expect(status([failed])).toBe("业务故障");
  expect(status([failed,{...failed,key:"secondary",paused:true}])).toBe("业务故障");
  expect(status([{...failed,confirmedDown:false}])).toBe("运行异常");
  expect(status([{...failed,type:"TCP"}])).toBe("运行异常");
  for(const state of ["正常","采样过期","待采样"]) {
    expect(status([failed,{...failed,key:"secondary",state}])).toBe("运行异常");
  }
});

it("offers setup only for businesses without an enabled web check",()=>{
  const app = {...system,accessUrl:"https://shop.example/app",resources:["monitor:entry"]};
  const monitor:Resource = {type:"HTTPS",key:"monitor:entry",name:"入口",alerts:0,state:"待采样"};
  const health = (paused:boolean)=>businessHealth([app],[{...monitor,paused}],endpoints,[])[0];
  expect(health(true)).toMatchObject({needsCheck:true,checkSuggestion:{url:app.accessUrl,inferred:false}});
  expect(health(false)).toMatchObject({needsCheck:false,checkSuggestion:null});
});

it("keeps the hour chart, 5-minute totals and ranking aligned across filters and pages",()=>{
  const {trend,windows}=hourlyTraffic(endpoints,[
    bucket("a",59,8,0),bucket("a",5,17,2),bucket("a",4,5,1),bucket("a",0,4,2),
    {...bucket("b",0,3,1),success:1,redirect:1,clientErrors:0,bytes:500,sensitive:1},
    {...bucket("unassigned",0,88,1),success:87,redirect:0,clientErrors:0,bytes:2000,sensitive:3},
  ]);
  expect(trend).toHaveLength(60);
  expect(trend[0].requests).toBe(8);
  expect(trend[1].requests).toBe(0);
  expect(trend[59]).toMatchObject({requests:7,known:7,failures:3,bytes:500,sensitive:1,redirect:1});
  expect(trend[58].sensitive).toBe(0);
  const systems=businessHealth([{...system,risks:1}],[],endpoints,windows);
  expect(systems[0].paths[0]).toMatchObject({known:9,failures:3});
  const page=healthPage({at:1,systems,trend},1,10,"全部业务","missing");
  expect(page.systems).toHaveLength(0);
  expect(page.top).toEqual([{id:"orders",name:"订单",requests:12}]);
  expect(page.risks).toBe(1);
  expect(page.errors).toEqual([{id:"orders",name:"订单",failures:4}]);
  expect(page.traffic.requests).toBe(12);
  expect(page.trend).toEqual(trend);
});
