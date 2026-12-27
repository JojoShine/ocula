import {expect,it,vi} from "vitest";
import {group} from "../review-signals";
import {addSource,webSource} from "../review-sources";

const host="example.org";
it("does not offer the server's public IP or local relay for blocking",()=>{
  vi.stubEnv("OCULA_NODE_IP_MAP","node=10.0.0.2=8.8.8.8");
  vi.stubEnv("OCULA_LOCAL_HOPS","node@1.1.1.1");
  try{
    for(const ip of ["8.8.8.8","1.1.1.1"])expect(webSource(host,ip,"peer",true)?.mode).toBe("protected");
  }finally{vi.unstubAllEnvs()}
});
it("shows reported addresses without trusting them and never proposes blocking a protected IP",()=>{
  expect(webSource(host,null,"unknown")).toBeUndefined();
  expect(webSource(host,"not an address","reported")).toBeUndefined();
  expect(webSource(host,"8.8.8.8","reported")).toMatchObject({ip:"8.8.8.8",mode:"unverified"});
  for(const ip of ["127.0.0.1","::1","172.17.0.2","8.8.8.8"])
    expect(webSource(ip==="8.8.8.8"?ip:host,ip,"peer",true)?.mode).toBe("protected");
  expect(webSource(host,"2606:4700:4700:0::1111","proxy",true)).toMatchObject({ip:"2606:4700:4700::1111",mode:"nginx"});
});
it("keeps each host and source, restricts mixed paths to nginx and separates unverified sources",()=>{
  const r=group("probe:1","web","敏感路径探测",host,0,1);
  addSource(r,webSource(host,"8.8.8.8","peer",true));
  expect(r.webSources?.[0].mode).toBe("both");
  addSource(r,webSource(host,"8.8.8.8","proxy"));
  addSource(r,webSource(host,"1.1.1.1","reported"));
  addSource(r,webSource("other.org","8.8.8.8","peer",true));
  expect(r.webSources?.map(s=>s.mode)).toEqual(["nginx","unverified","both"]);
  expect(r.origins).toEqual(["8.8.8.8"]);
});
