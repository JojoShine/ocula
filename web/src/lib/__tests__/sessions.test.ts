import { it,expect } from "vitest";
import { randomUUID } from "node:crypto";
import { flowWindow } from "../flow-window";
import { analyze, downloadResponse } from "../behavior-rules";
import { incidentLink } from "../incident-workflow";

it("requires a fresh consent epoch, consistent byte counters and only address metadata",()=>{
  const now=Date.now(),epoch=randomUUID();
  const row={local:"10.0.0.1",remote:"2001:db8::2",protocol:"TCP",localPort:443,remotePort:8000,tx:12,rx:7};
  const b={epoch,id:"c".repeat(32),start:now-60000,end:now,omitted:0,skipped:0,rows:[row],tx:12,rx:7};
  expect(flowWindow(b,epoch,now)?.tx).toBe(12);
  for(const raw of [{...b,epoch:randomUUID()},{...b,tx:11},{...b,start:now-700000},
    {...b,rows:[{...row,body:"forbidden"}]},{...b,rows:Array(129).fill(row)}])
    expect(flowWindow(raw,epoch,now)).toBeNull();
});
it("checks download identity thresholds separately from traffic volume",()=>{
  const stats={requests:3,actor:3,ip:3,anonymous:0,dormant:false,distinct:0,mature:false,downloadBytes:50*1048576};
  expect(analyze(stats,null)).toEqual([]);
  expect(analyze({...stats,downloads:2},null)).toEqual([]);
  expect(analyze({...stats,downloads:3},null)[0].code).toBe("BEHAVIOR_DOWNLOAD");
  expect(downloadResponse("GET",200,"/export","text/html")).toBe(false);
  expect(downloadResponse("GET",206,"/export","text/csv")).toBe(false);
  expect(downloadResponse("GET",200,"/app.js","application/octet-stream")).toBe(false);
  expect(downloadResponse("POST",200,"/exportReport","application/octet-stream")).toBe(true);
});
it("keeps bot credentials and query parameters out of incident links",()=>{
  expect(incidentLink("https://console.test/sub/","abc")).toBe("https://console.test/sub/#incident=abc");
  for(const base of ["http://console.test","https://user@console.test","https://example.test/?key=x","invalid"])
    expect(incidentLink(base,"abc")).toBe("");
});

it("keeps bytes and independent rows when a legacy TCP tuple spans multiple connections",()=>{
  const now=Date.now(),epoch=randomUUID();
  const row={local:"10.0.0.1",remote:"192.0.2.8",protocol:"TCP",localPort:5000,remotePort:443,
    direction:"out",tx:12,rx:7,first:now-4000,last:now-1000,since:now-2000};
  const other={...row,localPort:5001,since:now-5000};
  const b={epoch,id:"a".repeat(32),start:now-60000,end:now,omitted:0,skipped:0,rows:[row,other],tx:24,rx:14};
  const window=flowWindow(b,epoch,now);
  expect(window?.rows[0]).toMatchObject({direction:"unknown",first:row.first,last:row.last,tx:12,rx:7});
  expect(window?.rows[0].since).toBeUndefined();
  expect(window?.rows[1]).toEqual(other);
  expect(row.direction).toBe("out");
  for (const invalid of [{since:now},{direction:"udp_out",protocol:"UDP"},{process:"unapproved"},{domain:"unapproved.test"},{first:now-61000}])
    expect(flowWindow({...b,rows:[{...row,...invalid},other]},epoch,now)).toBeNull();
});
