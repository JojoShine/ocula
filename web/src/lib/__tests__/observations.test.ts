import { associationHints } from "../flow-window";
import { volumeDeviation } from "../traffic-insights";
import { compileMark,peerInfo } from "../traffic-marks";
import { configuredNetworks,internalHost } from "../internal-networks";
import { it,expect,vi } from "vitest";
import { analyzeEgress,analyzeReads,periodic } from "../observation-analysis";
import { flowWindow,egressSamples } from "../flow-window";
import { randomUUID } from "node:crypto";
import { visitQuality } from "../visit-quality";
import { IngestEventSchema } from "../protocol";

it("keeps app, crawler, robot, integration, internal traffic and unknown distinct",()=>{
  const e=IngestEventSchema.parse({host:"example.test",occurredAt:new Date().toISOString(),method:"GET",
    normalizedPath:"/orders",rawPath:"/orders",statusCode:200,authType:"none"});
  const category=(client:"mini"|"scanner"|"bot"|"service"|"app"|"other",path="/api")=>visitQuality({...e,normalizedPath:path,quality:{family:"other",client}},"a",true);
  expect(category("mini")).toMatchObject({clientType:"mini",trafficClass:"user"});
  expect(category("app").trafficClass).toBe("user");
  expect(category("bot").trafficClass).toBe("bot");
  expect(category("scanner").trafficClass).toBe("scanner");
  expect(category("service","/rpc/x").trafficClass).toBe("internal");
  expect(category("service","/webhook/x").trafficClass).toBe("partner");
  expect(category("other").trafficClass).toBe("unknown");
});
it("does not infer outgoing traffic from response bytes or accept unapproved metadata",()=>{
  const epoch=randomUUID(),now=Date.now();
  const flow={local:"10.0.0.2",remote:"192.0.2.1",protocol:"TCP",localPort:443,remotePort:5000,tx:500000000,rx:400,
    direction:"in",since:now-30000,first:now-30000,last:now,domain:"one.test",process:"demo"};
  const raw={id:"a".repeat(32),epoch,start:now-60000,end:now,rows:[flow],tx:flow.tx,rx:flow.rx,omitted:0,skipped:0};
  expect(flowWindow(raw,epoch,now)).toBeNull();
  expect(flowWindow(raw,epoch,now,true,false)).toBeNull();
  const b=flowWindow(raw,epoch,now,true,true);
  expect(b && egressSamples("a",b)).toEqual([]);
});
it("distinguishes connection opens from periodic observation windows",()=>{
  const group=Array.from({length:5},(_,i)=>{
    const at=new Date(Date.UTC(2026,1,1,4,i));
    return {agentId:"a",subject:"s",remote:"192.0.2.5",port:443,protocol:"TCP",at,first:at,since:at,tx:100n,rx:50n,groups:1,localPort:5600+i,domain:null,process:null};
  });
  expect(analyzeEgress(group,true,[]).codes).toEqual(["period"]);
  expect(analyzeEgress(group.map(s=>({...s,since:group[0].since})),true,[]).codes).toEqual([]);
  expect(analyzeEgress([{...group[0],remote:"192.168.2.2"}],false,["r"]).codes).toEqual([]);
  expect(analyzeEgress([group[0]],false,["r"]).codes).toContain("linked");
  expect(periodic([1,1,1,1,1])).toBe(false);
});
it("deduplicates repeated sensitive values and requires sufficient history",()=>{
  const now=Date.UTC(2026,1,1,16,55);
  const rows=Array.from({length:6},(_,i)=>({agentId:"a",actor:"credential",at:new Date(now-(5-i)*600000),endpoint:"api"+i,
    api:"a",business:null,hashes:Array.from({length:12},(_,j)=>i+"-"+j),sensitive:12,bytes:80,download:false,codes:[]}));
  const p=analyzeReads(rows,{actor:"credential",agentId:"a",days:3,windows:6,median:5},now);
  expect(p.codes).toEqual(["cross","slow","offhours","habit"]);
  expect(p.riskLevel).toBe("high");
  expect(p.conclusion).toContain("30 分钟跨至少 3 个接口");
  const normal=analyzeReads(rows.map(r=>({...r,hashes:["same"],ip:"203.0.113.9",host:"demo.test"})),undefined,now);
  expect(normal.codes).toEqual([]);
  expect(normal.riskLevel).toBe("normal");
  expect(normal.ips).toEqual(["203.0.113.9"]);
  expect(normal.hosts).toEqual(["demo.test"]);
});

it("scopes CIDR membership to a deployment and retains independent volume checks",()=>{
  const match=configuredNetworks(" 192.0.2.1 , 198.51.0.0/16,2001:db8::/32");
  expect(match("192.0.2.2")).toBe(false);
  expect(match("192.0.2.1")).toBe(true);
  expect(match("2001:db8::1")).toBe(true);
  expect(()=>configuredNetworks("198.51.0.0/33")).toThrow();
  expect(()=>configuredNetworks("198.51.0.0/")).toThrow();
  const at=new Date("2026-12-18T15:00:00Z");
  const s={remote:"198.51.100.1",protocol:"TCP",port:8090,agentId:"a",subject:"s",first:at,since:at,at,tx:60n*1048576n,rx:5n,localPort:4000,process:null,domain:null,groups:1};
  try{
    vi.stubEnv("OCULA_INTERNAL_IPS","198.51.0.0/16,203.0.113.1");
    expect(internalHost("198.51.0.0")).toBe(true);
    expect(internalHost("198.51.255.255")).toBe(true);
    expect(internalHost("198.52.0.0")).toBe(false);
    expect(internalHost("198.50.255.255")).toBe(false);
    expect(analyzeEgress([s],false,["prior"]).codes).toEqual(["large"]);
    vi.stubEnv("OCULA_INTERNAL_IPS","");
    expect(analyzeEgress([s],false,["prior"]).codes).toContain("new");
  }finally{vi.unstubAllEnvs();}
});

it("does not copy process ownership across sockets, or domains across shared hosts",()=>{
  const row={local:"10.0.0.1",remote:"192.0.2.1",protocol:"TCP" as const,localPort:53001,remotePort:443,tx:4,rx:4,since:1234};
  const first={...row,domain:"site.test",process:"job"};
  expect(associationHints([first],[row])[0]).toMatchObject({domainHint:"site.test",processHint:"job"});
  const [hint]=associationHints([first,{...first,domain:"other.test"}],[{...row,since:5555}]);
  expect(hint.shared).toBe(true);
  expect(hint.domainHint).toBeUndefined();
  expect(hint.processHint).toBeUndefined();
});
it("requires enough history, absolute size and relative deviation",()=>{
  const base={agentId:"a",subject:"s",days:3,windows:12,median:2*1048576};
  expect(volumeDeviation(8*1048576,base)).toBe(true);
  expect(volumeDeviation(7*1048576,base)).toBe(false);
  expect(volumeDeviation(1048576,{...base,median:1})).toBe(false);
  expect(volumeDeviation(9*1048576,{...base,days:2})).toBe(false);
});
it("limits network labels to selected nodes, time and CIDR",()=>{
  const at=new Date();
  const rule=compileMark({id:"r",agentId:"a",revision:1,startsAt:at,until:null,updatedAt:at,enabled:true,
    spec:{scope:"network",values:["192.0.2.0/24"],zone:"internal",tags:["svc"],name:"svc",trust:"known",note:"test"}});
  const peer={remote:"192.0.2.10",port:80,protocol:"TCP",at,agentId:"a"};
  expect(peerInfo([rule],peer).internal).toBe(true);
  for(const patch of [{agentId:"b"},{remote:"192.0.3.10"},{at:new Date(+at-1000)}])
    expect(peerInfo([rule],{...peer,...patch}).internal).toBe(false);
});

it("keeps self connections in raw flows but out of outbound samples for this node only",()=>{
  const epoch=randomUUID(),now=Date.now();
  const rows=["127.0.0.2","::1","10.0.0.2","203.0.113.1","10.0.0.3","203.0.113.10"].map((remote,i)=>({
    local:"10.0.0.2",remote,localPort:4000+i,remotePort:5432,tx:1,rx:1,
    protocol:i===3?"UDP":"TCP",direction:i===3?"udp_out":"out",first:now-1000,since:now-1000,last:now,
  }));
  const window=flowWindow({id:"a".repeat(32),epoch,start:now-2000,end:now,rows,tx:6,rx:6,omitted:0,skipped:0},epoch,now)!;
  try{
    vi.stubEnv("OCULA_NODE_IP_MAP","a=10.0.0.2=203.0.113.1");
    const peers=(id:string)=>egressSamples(id,window).map(s=>s.remote);
    expect(peers("a")).toEqual(["10.0.0.3","203.0.113.10"]);
    expect(peers("b")).toContain("203.0.113.1");
    vi.stubEnv("OCULA_NODE_IP_MAP","a=10.0.0.2=203.0.113.1,b=10.0.0.3=203.0.113.1");
    expect(peers("a")).toContain("203.0.113.1");
    expect(window.rows).toHaveLength(6);
  }finally{vi.unstubAllEnvs()}
});
