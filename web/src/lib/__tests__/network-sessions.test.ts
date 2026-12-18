import { expect,it } from "vitest";
import { defaultPreference,readPreference,sessionPage,type SessionRow } from "../network-sessions";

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
