import { expect, it } from "vitest";
import { covered, proxyInput, resolveProxyRoute } from "./proxy-routes";

const r={id:"route",port:6002,host:"site.test",backendPrefix:"/api",publicPrefix:"/visitor/api",approved:false};
it("matches exact listeners and path segments once, retaining normalized paths",()=>{
  const map=(path:string,port:number|undefined,host=r.host)=>resolveProxyRoute([r],host,port,path,path);
  expect(map("/api/orders/{id}",6002)).toEqual({publicPath:"/visitor/api/orders/{id}",approved:false,
    visit:{proxyRouteId:"route",backendPath:"/api/orders/{id}",backendPort:6002}});
  expect(map("/api",6002)?.publicPath).toBe("/visitor/api");
  expect(map("/api/auth",undefined)).toBeUndefined();
  expect(map("/api/auth",3001)).toBeUndefined();
  expect(map("/api/auth",6002,"another.test")).toBeUndefined();
  for(const path of ["/api2","/api/../a","/api//a","/api/%2F","/api?a","/visitor/api"])
    expect(map(path,6002)).toBeUndefined();
  expect(resolveProxyRoute([r,r],r.host,r.port,"/api","/api")).toBeUndefined();
  expect(resolveProxyRoute([{...r,backendPrefix:"/"}],r.host,r.port,"/visitor/sync","/visitor/sync")?.publicPath)
    .toBe("/visitor/api/visitor/sync");
});
it("requires a concrete business rule and rejects unsafe prefixes",()=>{
  expect(covered(r,[{host:r.host,path:"/visitor"}])).toBe(true);
  for(const rule of [{host:r.host},{path:"/visitor"},{host:r.host,path:"/visit"},{host:r.host,path:"/visitor",port:443}])
    expect(covered(r,[rule])).toBe(false);
  const create={action:"create",businessId:"b",agentId:"a",host:r.host,port:6002,backendPrefix:"/",publicPrefix:"/visitor"};
  expect(proxyInput.safeParse(create).success).toBe(true);
  for(const publicPrefix of ["/","/visitor/../other","/visitor?x","/visitor//api"])
    expect(proxyInput.safeParse({...create,publicPrefix}).success).toBe(false);
});
