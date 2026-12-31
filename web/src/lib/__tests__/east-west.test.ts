import {describe,it,expect} from "vitest";
import {day,step} from "../baseline-rules";
import {eastWestPage,evaluateRelation,newTargets,type Snapshot} from "../east-west";
import {compileMark,peerBusiness,peerInfo} from "../traffic-marks";

const now=day*5;
const peer={agentId:"a",protocol:"TCP",port:5432,remote:"10.0.0.1",at:new Date(now)};
const active=new Set(["a","b","c"]);
function rule(agentId:string,businessId:string,scope="service",startsAt=0){
  const remote=scope==="network"?"10.0.0.0/8":peer.remote;
  return compileMark({id:agentId,agentId,enabled:true,revision:1,until:null,updatedAt:new Date(),startsAt:new Date(startsAt),
    spec:{scope,values:[remote],protocol:"TCP",port:5432,businessId,trust:"known",zone:"auto",tags:["checked"],note:"ok",name:"db"}});
}
describe("east-west ownership",()=>{
  it("uses exact service evidence across nodes without inheriting permissions or labels",()=>{
    const rules=[rule("b","db"),rule("c","host","address")];
    expect(peerBusiness(rules,peer,active)).toEqual({businessId:"db",origin:"shared"});
    expect(peerInfo(rules,peer)).toEqual({internal:true,tags:[],mark:undefined});
    expect(peerBusiness(rules,{...peer,port:80},active)?.businessId).toBe("host");
    expect(peerBusiness([rule("a","own","address"),...rules],peer,active)?.businessId).toBe("own");
    expect(peerBusiness([rule("c","other"),...rules],peer,active)?.origin).toBe("conflict");
  });
  it("respects agent scope, time and network boundaries",()=>{
    expect(peerBusiness([rule("b","other")],peer,new Set(["a"]))).toBeUndefined();
    expect(peerBusiness([rule("b","other","service",now+1)],peer,active)).toBeUndefined();
    expect(peerBusiness([rule("b","other","network")],peer,active)).toBeUndefined();
    expect(peerBusiness([rule("b","other")],peer,active,{internal:false,mark:undefined,tags:[]})).toBeUndefined();
  });
});
it("requires previous coverage and counts distinct first IPs or ports within the same 5 minutes",()=>{
  const coverage=[{agentId:"a",start:new Date(day),ready:new Date(2*day),windows:100,incomplete:0,latest:new Date(now)}];
  const group=Array.from({length:8},(_,i)=>({...peer,remote:"10.0.0."+i,subject:String(i),first:new Date(now)}));
  expect(newTargets(group,coverage,0).get("a/1")?.targets.size).toBe(8);
  expect(newTargets(group.map((r,i)=>({...r,remote:peer.remote,port:i+10})),coverage,0).get("a/1")?.services.size).toBe(8);
  expect(newTargets([...group,{...group[1],first:new Date(now-step),subject:"earlier"}],coverage,0).get("a/2")?.targets.size).toBe(7);
  expect(newTargets(group,[{...coverage[0],ready:null}],0).size).toBe(0);
  expect(newTargets(group,[{...coverage[0],start:new Date(now-day+1)}],0).size).toBe(0);
  expect(newTargets(group,coverage,now+1).size).toBe(0);
});
const row:Snapshot["rows"][number]={...peer,at:new Date(now).toISOString(),first:new Date(now).toISOString(),
  node:"app",ip:"10.1.1.1",subject:"TCP / 10.0.0.1 / 5432",process:null,domain:null,tx:9,rx:2,peak:4,groups:1,
  ownership:"资产绑定",source:"a",targetId:"db",target:"Database",service:undefined,watch:false,gateway:false,
  cross:true,fresh:true,fanout:0,ports:0,pending:0,learned:2,reason:null,lastDeviation:undefined};
it("denies only future observations and never hides anomalies for an authorized dependency",()=>{
  const p={agentId:"a",subject:row.subject,revision:1,decision:"deny",updatedAt:new Date(now),note:"rule"};
  expect(evaluateRelation(row,p).violated).toBe(false);
  expect(evaluateRelation(row,{...p,updatedAt:new Date(now-1)}).violated).toBe(true);
  expect(evaluateRelation(row,{...p,decision:"allow"}).priority).toBe(0);
  expect(evaluateRelation({...row,fanout:8,pending:2},{...p,decision:"allow"}).reasons).toHaveLength(2);
});
it("keeps topology totals, paging, alert filtering and scoped drilldown consistent",()=>{
  const rows=Array.from({length:14},(_,i)=>({...row,port:100+i,subject:"tcp/"+i,agentId:i===0?"b":"a",cross:i===0,fresh:false}));
  const snap:Snapshot={rows,missing:[],nodes:[],now,days:7};
  const args={filter:"all",page:1,edge:"",q:"database"} as const;
  const graph=eastWestPage(snap,[],{...args,view:"graph"});
  expect(graph.total).toBe(2);
  expect(graph.graph[0]).toMatchObject({links:13,tx:117,rx:26});
  expect(eastWestPage(snap,[],{...args,view:"links",edge:graph.graph[0].key,page:2}).rows).toHaveLength(1);
  expect(eastWestPage(snap,[],{...args,view:"alerts"}).total).toBe(1);
});
