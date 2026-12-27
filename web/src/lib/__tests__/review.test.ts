import {it,expect} from "vitest";
import {probeGroups,frequency,securitySignal} from "../review";
const rows=Array.from({length:30},(_,i)=>({id:String(i),at:299999+i,ip:"192.0.2.1",host:"site",port:80,agent:"node",path:"/.env."+i,status:404,blocked:false,request:String(i),basis:"peer",rule:"probe"}));
it("groups distinct probes over a window boundary without assuming 404 is blocked",()=>{
 const result=probeGroups([...rows,{...rows[0],id:"second-rule"}]);
 expect(result).toHaveLength(1);
 expect(result[0]).toMatchObject({count:30,state:"pending",blocked:0});
 expect(probeGroups(rows.slice(0,4))[0].state).toBe("watch");
 expect(probeGroups(rows.map(r=>({...r,agent:r.id})))).toHaveLength(30);
 expect(probeGroups(rows.map(r=>({...r,basis:"unknown"}))).some(g=>g.state==="pending")).toBe(false);
});
it("rejects isolated peaks and missing baseline",()=>{
 expect(frequency("/login",[50,1,2,3,3,1])).toBe(false);
 expect(frequency("/login",[50,51])).toBe(false);
 expect(frequency("/login",[50,51,2,3,3,1])).toBe(true);
});
it("keeps operations separate",()=>{
 expect(securitySignal({kind:"host",fingerprint:"agent:a:sshFailures"})).toBe(true);
 for(const metric of ["stale","disk","nginxResponse","oomKills"]) expect(securitySignal({kind:"host",fingerprint:"agent:a:"+metric})).toBe(false);
});

import {correlate,type Observation} from "../incidents";
it("only combines different findings with a shared request, never by business alone",()=>{
 const signals:Observation[]=["one","two","three","unrelated"].map(sourceId=>({
   businessId:"shop",sourceId,kind:"risk",fingerprint:"risk:"+sourceId,title:"case",severity:"critical",
   openedAt:new Date(10),lastSeenAt:new Date(10),resource:null,detail:"",requests:null,known:null,failures:null,reopenCount:null,endpoints:[]
 }));
 const requests=new Map(signals.slice(0,3).map(s=>[s.fingerprint,"visit:1"]));
 expect(correlate(signals,[],requests).map(b=>b.signals.length)).toEqual([3,1]);
});
it("does not promote sparse probes or a spoofed source and counts explicit blocks separately",()=>{
 expect(probeGroups(rows.map((r,i)=>({...r,at:i*80000})))[0].state).toBe("watch");
 expect(probeGroups(rows.map((r,i)=>({...r,path:"/.env",blocked:i%2===0})))[0]).toMatchObject({state:"pending",count:30,blocked:15});
 expect(probeGroups(rows.map(r=>({...r,basis:"reported"}))).every(g=>g.state==="watch")).toBe(true);
});
