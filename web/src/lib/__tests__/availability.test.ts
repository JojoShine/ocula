import { createServer } from "node:http";
import { expect, it } from "vitest";
import { checkState, extractJsonPath, monitorConfig, monitorInput, snmpRate, statusMatches } from "../availability";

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

it("evaluates HTTP status ranges, JSON path assertions, query params and custom headers",async()=>{
  expect(statusMatches(200,"")).toBe(true);
  expect(statusMatches(204,"200,204")).toBe(true);
  expect(statusMatches(302,"200-299")).toBe(false);
  expect(extractJsonPath({data:{ok:true,items:[{code:0}]}},"data.items.0.code")).toBe(0);
  expect(monitorConfig.safeParse({method:"POST",query:"ping=1",headers:{"X-Key":"abc"},expectStatus:"200",expectBody:"UP",jsonPath:"status",jsonValue:"UP",maxLatencyMs:1500,tlsWarnDays:15}).success).toBe(true);

  const server = createServer((req, res) => {
    const okHeader = req.headers["x-probe"] === "ocula" && req.headers["user-agent"] === "Ocula-HealthCheck/1.0";
    const okQuery = req.url === "/health?mode=deep";
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify({ code: okHeader && okQuery ? 0 : 500, status: okHeader && okQuery ? "UP" : "BAD" }));
  });
  await new Promise<void>(resolve => server.listen(0, "127.0.0.1", resolve));
  const addr = server.address();
  const port = typeof addr === "object" && addr ? addr.port : 0;
  try {
    const { checkService } = await import("../service-check");
    const base = { kind: "http", host: "127.0.0.1", port, path: "/health", ifIndex: 0, sealed: null };
    const pass = await checkService({
      ...base,
      config: { method: "POST", query: "mode=deep", headers: { "X-Probe": "ocula" }, body: "{\"ping\":1}", expectStatus: "200", expectBody: "UP", jsonPath: "code", jsonValue: "0" },
    }, { skipAuthCheck: true });
    expect(pass.ok).toBe(true);

    const failJson = await checkService({
      ...base,
      config: { method: "GET", query: "mode=wrong", expectStatus: "200", jsonPath: "code", jsonValue: "0" },
    }, { skipAuthCheck: true });
    expect(failJson.ok).toBe(false);
    expect(failJson.message).toContain("JSON code=500");
  } finally {
    await new Promise<void>(resolve => server.close(() => resolve()));
  }
});
