import { expect, it } from "vitest";
import type { Business } from "../business";
import { linkCollectors, trafficCollector } from "../business-collectors";
import { businessHealth } from "../business-health";

const now=Date.now();
const applied={network:true,logs:true,host:false,discovery:true};
const modules={applied,networkState:"running",iface:"eth0",ports:"80",captured:30};
const stats={queued:0,sentEvents:1,droppedCount:0,failedBatches:0,uptimeSec:10,statsReceivedAt:now,
  modules,logCollection:{state:"collecting",confirmedLines:1}};
const node={id:"a",name:"192.0.2.1 · 统一 Agent",status:"active",mode:"unified",lastHeartbeatAt:new Date(now),statsJson:stats};
const agent=trafficCollector(node,now);
const business:Business={id:"s",name:"Demo",owner:"",unit:"",importance:"一般",environment:"生产",accessUrl:null,
  apis:1,rules:[],resources:[],state:"正常",alerts:0,risks:0,total:0,success:0};
const endpoint={businessId:"s",host:"192.0.2.1"};

it("combines route nodes, visits and manual links without altering manual assignments",()=>{
  const s={...business,resources:["agent:b"]};
  const other={...business,id:"t"};
  linkCollectors([s,other],[agent,{...agent,key:"agent:b",name:"B"}],
    [{...endpoint,routed:["a","b"],observed:["a"]},endpoint]);
  expect(s.resources).toEqual(["agent:b"]);
  expect(s).toMatchObject({collectors:[{key:"agent:b",source:"手动关联"},{key:"agent:a",source:"近 24 小时流量"}]});
  expect(other).toMatchObject({collectors:[]});
});

it("does not infer idle coverage for ambiguous IPs, host-only nodes or broken collection",()=>{
  const s={...business};
  const health=()=>businessHealth([s],[],new Map(),[])[0].state;
  linkCollectors([s],[agent],[endpoint]);
  expect(health()).toBe("业务空闲");
  linkCollectors([s],[agent,{...agent,key:"agent:b"}],[endpoint]);
  expect(health()).toBe("监控不完整");
  for (const failed of [
    trafficCollector({...node,lastHeartbeatAt:new Date(now-121000)},now),
    ...[{statsReceivedAt:now-121000},{recentLoss:true},{modules:{...modules,networkState:"error"}},
      {logCollections:[{state:"collecting"},{state:"retrying"}]},
      {modules:{...modules,applied:{...applied,network:false,logs:false}}}
    ].map(change=>trafficCollector({...node,statsJson:{...stats,...change}},now)),
  ]) {
    linkCollectors([s],[failed],[{...endpoint,routed:["a"]}]);
    expect(health()).toBe("监控不完整");
  }
  linkCollectors([s],[agent],[{...endpoint,routed:["a","removed"]}]);
  expect(health()).toBe("监控不完整");
  linkCollectors([s],[agent],[{...endpoint,host:"192.0.2.10"}]);
  expect(health()).toBe("监控不完整");
});
