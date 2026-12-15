import { expect, it } from "vitest";
import { checkState, monitorInput, snmpRate } from "../availability";

const endpoint = {kind:"https",host:"tbtparent.me",port:443,name:"控制台",path:"/ocula/api/v1/health"};
it("accepts one configured endpoint, without credentials, redirects or a query",()=>{
  expect(monitorInput.safeParse(endpoint).success).toBe(true);
  for(const override of [{host:"a:123"},{host:"user@host"},{host:"-x"},{port:70000},{path:"//host"},{path:"/?token=a"},{path:"/\n"},{kind:"udp"}]){
    expect(monitorInput.safeParse({...endpoint,...override}).success).toBe(false);
  }
});
it("does not open or recover on one check or across a collection gap",()=>{
  const rows=(...values:boolean[])=>values.map((ok,i)=>({ok,at:new Date(300000-i*60000)}));
  expect(checkState(rows(false,false,false))).toBe("open");
  expect(checkState(rows(false,false))).toBeUndefined();
  expect(checkState(rows(true,true,false))).toBe("recover");
  expect(checkState(rows(true,false,false))).toBeUndefined();
  const gap=rows(false,false,false); gap[2].at=new Date(0);
  expect(checkState(gap)).toBeUndefined();
});
it("computes octet counter rates without rounding 64-bit counters or inventing a rate on reset",()=>{
  expect(snmpRate("9007199254740993","9007199254741003",10)).toBe(1);
  expect(snmpRate("10","0",60)).toBeUndefined();
  expect(snmpRate("0","1",200)).toBeUndefined();
  expect(snmpRate(undefined,"1",20)).toBeUndefined();
});

it("records elapsed time per check, independent of server uptime",async()=>{
  const { checkService } = await import("../service-check");
  const started = performance.now();
  const result = await checkService({host:"invalid target"} as import("@prisma/client").ServiceMonitor);
  expect(result.ok).toBe(false);
  expect(result.ms).toBeLessThanOrEqual(Math.ceil(performance.now()-started));
});
