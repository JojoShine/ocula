import { expect,it } from "vitest";
import { pairErrors,type ErrorObservation } from "../server-error-pairs";

const row=(id:string,ms:number,extra:Partial<ErrorObservation>={}):ErrorObservation=>{
  const wire=id.startsWith("w");
  return {id,agentId:"a",source:wire?"network":"log:file",ip:wire?"192.0.2.1":null,
    occurredAt:new Date(ms),method:"POST",normalizedPath:"/submit",clientType:"app",httpStatus:500,
    bytes:wire?276:288,resourceKind:"api",businessId:"shop",...extra};
};

it("pairs complementary sources once even at a second boundary, retaining retries",()=>{
  const rows=[row("w1",1150),row("w2",1975),row("l1",1000),row("l2",2000),row("l3",2000)];
  expect(pairErrors(rows).size).toBe(2);
  expect(pairErrors(rows.reverse()).size).toBe(2);
  expect(pairErrors([row("w1",1010),row("l1",2000)]).size).toBe(0);
});
it("matches the access parser's redacted image suffix and preserves log-only hits",()=>{
  const img={method:"GET",bytes:173,httpStatus:502};
  const wire={...img,resourceKind:"static",normalizedPath:"/i/{id}/ab1234567890abcdef1234.png"};
  const log={...img,normalizedPath:"/i/{id}/{redacted}"};
  expect(pairErrors([row("l1",1000,log),row("l2",1000,log),row("w1",2320,wire)]).size).toBe(1);
  expect(pairErrors([row("l1",1000,log),row("w1",1000,{...wire,normalizedPath:"/i/{id}/logo.png"})]).size).toBe(0);
});
it("keeps incompatible observations, ambiguous peers and independent streams separate",()=>{
  for(const extra of [{httpStatus:503},{bytes:287},{agentId:"b"},{businessId:"other"},{method:"GET"},
    {normalizedPath:"/other"},{ip:"192.0.2.2"},{clientType:"browser"}])
    expect(pairErrors([row("w",1000),row("l",1000,extra)]).size).toBe(0);
  expect(pairErrors([row("w",1000),row("w2",1200,{ip:"192.0.2.2"}),row("l",1000)]).size).toBe(0);
  expect(pairErrors([row("w",1000),row("l",1000),row("l2",1000,{source:"log:two"})]).size).toBe(0);
});

it("reserves later masked access logs for retries with no earlier match",()=>{
  const img={method:"GET",bytes:173,httpStatus:502};
  const wire={...img,resourceKind:"static",normalizedPath:"/icons/aaa012345678901234567.png"};
  const log={...img,normalizedPath:"/icons/{redacted}"};
  const burst=(n:number,ms:number,network:boolean)=>Array.from({length:n},(_,i)=>
    row((network?"w":"l")+ms+"-"+i,ms,network?wire:log));
  const rows=[...burst(10,53000,false),...burst(5,55000,false),...burst(2,53395,true),
    ...burst(6,54108,true),...burst(1,55693,true),...burst(3,56403,true)];
  expect(pairErrors(rows).size).toBe(12);
  expect(new Set(pairErrors(rows.reverse()).values()).size).toBe(12);
});
