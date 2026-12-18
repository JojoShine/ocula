import { expect,it } from "vitest";
import { sessionHost,sessionProfiles } from "../session-host";
import { sessionDirection,type SessionFilter,defaultPreference,readPreference,sessionPage,type SessionRow } from "../network-sessions";

const row=(i:number):SessionRow=>({session:"batch:"+i,local:"10.0.0.1",localPort:i+1,remote:"192.0.2.2",remotePort:443,
  protocol:"TCP",tx:i,rx:200-i*2,last:1000+i,internal:false,tags:[]});
const query={...defaultPreference,zone:"all" as const,page:1,domain:"",businessId:"",process:""};
it("orders the complete window before pagination without moving original identifiers",()=>{
  const rows=Array.from({length:80},(_,i)=>row(i));
  expect(sessionPage(rows,query).rows[0].session).toBe("batch:0");
  expect(sessionPage(rows,{...query,sort:"tx"}).rows[0].session).toBe("batch:79");
  expect(sessionPage(rows,{...query,sort:"last",page:2}).rows[0].session).toBe("batch:29");
  expect(sessionPage(rows,{...query,sort:"rx",order:"asc"}).rows[0].session).toBe("batch:79");
  expect(sessionPage(rows,{...query,sort:"local",order:"asc"}).rows[9].localPort).toBe(10);
  expect(rows[0].session).toBe("batch:0");
});
it("separates risk, unknown ownership and missing fields from traffic volume",()=>{
  const rows:SessionRow[]=[row(1),{...row(2),risk:"watch"},{...row(3),risk:"open"},{...row(4),risk:"confirmed"}];
  expect(sessionPage(rows,{...query,sort:"risk"}).rows.map(r=>r.tx)).toEqual([4,3,2,1]);
  rows[0].mark={name:"known",scope:"address",values:[rows[0].remote],tags:[],trust:"known",zone:"auto",note:"verified"};
  rows[1].domain="example.test";
  expect(sessionPage(rows,{...query,sort:"unknown"}).rows.map(r=>r.tx)).toEqual([3,4,2,1]);
  expect(sessionPage(rows,{...query,sort:"domain",order:"asc"}).rows[0].tx).toBe(2);
});
it("combines filters including attributed hints and supports unassigned business",()=>{
  const rows=[row(1),{...row(2),internal:true,processHint:"Worker",domainHint:"a.example.test"}];
  expect(sessionPage(rows,{...query,zone:"internal",domain:"EXAMPLE",process:"work",businessId:"__none__"}))
    .toMatchObject({total:1,unfiltered:2,rows:[{session:"batch:2"}]});
  expect(sessionPage(rows,{...query,zone:"public",domain:"example"}).total).toBe(0);
});
it("restores only valid saved sort settings",()=>{
  expect(readPreference("process:asc")).toEqual({sort:"process",order:"asc"});
  for(const input of [null,"bad:desc","last:bad","total:asc:foo"])expect(readPreference(input)).toEqual(defaultPreference);
});

it("distinguishes inbound peers from local, internal, estimated and unknown traffic",()=>{
  const list:SessionRow[]=[
    {...row(0),direction:"in",tx:700,rx:1},
    {...row(1),direction:"out"},
    {...row(2),direction:"udp_in",protocol:"UDP"},
    {...row(3),direction:"udp_out",protocol:"UDP",internal:true},
    {...row(4),direction:"out",self:true},
    {...row(5),direction:"unknown"},
  ];
  const result=(zone:SessionFilter["zone"])=>sessionPage(list,{...query,zone}).rows.map(r=>r.session).sort();
  expect(result("inbound")).toEqual(["batch:0","batch:2"]);
  expect(result("outbound")).toEqual(["batch:1"]);
  expect(result("internal")).toEqual(["batch:3"]);
  expect(result("self")).toEqual(["batch:4"]);
  expect(result("unknown")).toEqual(["batch:5"]);
  expect(result("public")).toEqual(["batch:0","batch:1","batch:2","batch:5"]);
  expect(list.map(r=>sessionDirection(r).label)).toEqual(["公网入站","公网出站","推测公网入站","推测内网出站","本机通信","方向未知"]);
  expect(list.map(r=>sessionDirection(r).arrow)).toEqual(["→","←","→","←","←","—"]);
});

it("uses only verified bindings on the current node and rejects shared addresses",()=>{
  const locals=new Set(["172.16.1.1","10.0.0.1"]);
  const entry="a=172.16.1.1=203.0.113.1";
  const host=sessionHost("a",locals,entry);
  expect(host.isSelf("10.0.0.1")).toBe(true);
  expect(host.isSelf("203.0.113.1")).toBe(true);
  expect(host.isSelf("203.0.113.2")).toBe(false);
  expect(host.aliases.get("172.16.1.1")).toBe("203.0.113.1");
  expect(sessionHost("b",locals,entry).aliases.size).toBe(0);
  expect(sessionHost("a",new Set(["10.0.0.1"]),entry).aliases.size).toBe(0);
  for(const config of [entry+",b=10.0.0.1=203.0.113.1",entry+",a=172.16.1.1=203.0.113.2","invalid","a=172.16.1.1=10.0.0.1"]){
    expect(sessionHost("a",locals,config).aliases.size).toBe(0);
  }
});

it("looks up only public peers and verified public bindings in the offline database",async()=>{
  const profiles=await sessionProfiles([{...row(0),remote:"198.51.100.1",internal:true,publicIp:"120.24.78.68"},
    {...row(1),remote:"10.0.0.3",internal:true}, {...row(2),remote:"192.0.2.123",self:true}]);
  expect(Object.keys(profiles)).toEqual(["120.24.78.68"]);
  expect(profiles["120.24.78.68"]).toMatchObject({location:"中国 · 广东省 · 深圳市",provider:"阿里云"});
});
