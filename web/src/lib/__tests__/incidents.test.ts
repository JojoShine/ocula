import { expect, it } from "vitest";
import { correlate, summarize, signalUpdate, type Observation } from "../incidents";

const start = Date.parse("2026-12-16T04:58:00Z");
function signal(sourceId:string, offset:number, businessId="orders"):Observation {
  const at = new Date(start+offset*1000);
  return {businessId,sourceId,reopenCount:null,kind:"host",fingerprint:"agent:"+sourceId,openedAt:at,lastSeenAt:at,
    title:"CPU",detail:"95%",severity:"medium",resource:"agent:1",endpoints:[],requests:null,known:null,failures:null};
}

it("groups within five minutes of the first signal across clock boundaries, never chains or crosses businesses",()=>{
  const batches = correlate([signal("c",301),signal("a",0),signal("b",300),signal("a",0,"store")],[]);
  expect(batches.map(b=>b.signals.map(s=>s.businessId+"/"+s.sourceId))).toEqual([
    ["orders/a","orders/b"],["store/a"],["orders/c"],
  ]);
});

it("joins newly detected signals to the matching open incident only",()=>{
  const existing = [{id:"early",businessId:"orders",openedAt:new Date(start)},
    {id:"unrelated",businessId:"store",openedAt:new Date(start+120000)}];
  const batches = correlate([signal("a",10),signal("b",150),signal("c",310)],existing);
  expect(batches.map(b=>[b.incidentId,b.signals.length])).toEqual([["early",2],[undefined,1]]);
});

it("counts a host or endpoint once across evidence and separates resource clues from observed failures",()=>{
  const a=signal("cpu",0);
  const b={...signal("disk",1),endpoints:["GET /one"]};
  const c={...signal("rate",3),kind:"traffic",resource:null,severity:"high",endpoints:["GET /one","GET /two"],
    requests:2000,known:2000,failures:160};
  expect(summarize([a,b,c])).toMatchObject({resources:1,endpoints:2,requests:2000,failures:160,severity:"high"});
  expect(summarize([a])).toMatchObject({endpoints:0,requests:null,failures:null});
});

it("keeps missing 5xx samples pending and the highest failure window intact on repeated polls",()=>{
  const old = {...signal("5xx",0),kind:"traffic",failures:160,uncertain:false};
  const at = new Date(start+60000);
  expect(signalUpdate(old,undefined,true,at)).toEqual({uncertain:true});
  expect(signalUpdate(old,undefined,false,at)).toMatchObject({endedAt:at});
  expect(signalUpdate(old,old,false,at)).toBeNull();
  expect(signalUpdate(old,{...old,failures:50,lastSeenAt:at},false,at)).toEqual({lastSeenAt:at,uncertain:false});
  expect(signalUpdate(old,{...old,failures:180,lastSeenAt:at},false,at)).toMatchObject({failures:180,observedAt:at});
});
it("ends the previous episode when a fact has already reopened before the next poll",()=>{
  const old = {...signal("fact",0),kind:"risk",reopenCount:1,uncertain:false};
  const at = new Date(start+60000);
  expect(signalUpdate(old,{...old,reopenCount:2,lastSeenAt:at},false,at)).toMatchObject({endedAt:at});
});
