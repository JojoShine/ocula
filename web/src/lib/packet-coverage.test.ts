import { expect, it } from "vitest";
import { proxyStatus } from "./packet-coverage";

const member={host:"test.local",normalizedPath:"/erp/api/auth/login",observedPort:0,
  routeIds:[] as string[],logs:true,pending:false,expired:false};
const route={id:"r",host:member.host,port:3188,publicPrefix:"/erp/api",backendPrefix:"/api",
  monitors:[{host:member.host,kind:"https",port:443,path:"/erp/"}],
  network:"采集中",authorization:"已授权",sample:true};

it("separates a configured route from an observed request even with older logs",()=>{
  const result=proxyStatus(member,[route],false);
  expect(result).toMatchObject({status:"waiting",proxy:{entry:"https://test.local:443",
    port:3188,path:"/api/auth/login",observed:false,logs:true}});
  expect(result?.reason).toContain("等待新业务请求");
  expect(proxyStatus({...member,routeIds:["r"]},[route],true)).toMatchObject({status:"ready",proxy:{observed:true}});
  expect(proxyStatus({...member,routeIds:["old"]},[route],false)?.proxy?.observed).toBe(false);
});

it("does not invent a listener, merge ambiguous routes or cross a path boundary",()=>{
  for(const change of [{observedPort:8080},{host:"other.local"},{normalizedPath:"/erp/api2"},
    {normalizedPath:"/erp/api/../unsafe"}]){
    expect(proxyStatus({...member,...change},[route],false)).toBeUndefined();
  }
  expect(proxyStatus(member,[route,{...route,id:"r2",port:3189}],false)?.proxy).toBeUndefined();
  const other={...route,backendPrefix:"/",monitors:[{...route.monitors[0],path:"/another"}]};
  expect(proxyStatus(member,[other],false)?.proxy).toMatchObject({entry:"test.local",path:"/auth/login"});
});

it("explains inactive ports, pending authorization and disabled ordinary sampling",()=>{
  for(const change of [{network:"端口未启用"},{authorization:"待同步"},{sample:false}]){
    expect(proxyStatus(member,[{...route,...change}],false)?.status).toBe("off");
  }
  expect(proxyStatus({...member,pending:true},[route],false)?.reason).toContain("补传");
  expect(proxyStatus({...member,expired:true},[route],false)?.reason).toContain("过期");
});
