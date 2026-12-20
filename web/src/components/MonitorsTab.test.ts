import React from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { afterEach,beforeEach,expect,it,vi } from "vitest";
import type { Monitor } from "@/lib/availability";
import { MonitorSummary } from "./MonitorsTab";

beforeEach(()=>{
  vi.stubGlobal("React",React);
  vi.useFakeTimers().setSystemTime(new Date("2026-12-20T12:00:00Z"));
});
afterEach(()=>{vi.useRealTimers();vi.unstubAllGlobals();});

const check={at:"2026-12-20T12:00:00Z",ok:true,ms:47,message:"HTTP 200",metrics:{expires:"2026-12-26T12:00:00Z"}};
const service:Monitor={id:"1",name:"健康检查",kind:"https",host:"demo.test",port:443,path:"/health",ifIndex:0,
  paused:false,total:100,success:99,avgMs:54,checks:[check]};
function render(row:Monitor,compact=true){
  return renderToStaticMarkup(React.createElement(MonitorSummary,{row,range:"24 小时",compact})).replace(/<[^>]*>/g,"");
}

it("keeps service status, period metrics and a short TLS reminder on the card",()=>{
  const html=render(service);
  for(const value of ["正常","99.00%","54 ms","99 / 100","证书剩余 6 天","HTTP 200","查看详情"])expect(html).toContain(value);
  expect(html).not.toContain("TLS 证书到期");
  expect(render(service,false)).toContain("TLS 证书到期");
});

it("summarizes interface rates and keeps SNMP counters in details",()=>{
  const nic:Monitor={...service,kind:"snmp3",port:161,path:"",ifIndex:2,checks:[{...check,message:"接口运行正常",
    metrics:{iface:"eth0",uptime:480,state:1,interfaces:12,rxBps:125000,txBps:0,inErrors:8}}]};
  const html=render(nic);
  for(const value of ["eth0","入站","出站","1 Mbps","0 bps","99.00%"])expect(html).toContain(value);
  expect(html).not.toMatch(/管理进程运行|累计接收错误/);
  expect(render(nic,false)).toContain("累计接收错误 8");
});

it("distinguishes missing, paused, stale and failed checks",()=>{
  const empty=render({...service,checks:[],total:0,success:0,avgMs:null});
  expect(empty).toContain("待采样");
  expect(empty).not.toMatch(/NaN|0\.00%|0 ms/);
  expect(render({...service,paused:true})).toContain("已暂停");
  expect(render({...service,checks:[{...check,ok:false,message:"连接超时",metrics:{}}]})).toContain("连接超时");
  vi.advanceTimersByTime(121000);
  expect(render(service)).toContain("采样过期");
});
