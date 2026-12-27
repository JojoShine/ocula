import React, { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { afterAll, expect, it, vi } from "vitest";
import { HostMetrics } from "./HostMetrics";
import { securityKeys } from "@/lib/host-security";

vi.stubGlobal("React", React);
afterAll(() => vi.unstubAllGlobals());

const complete = Object.fromEntries(securityKeys.map(k => [k, 0]));
function render(security: Record<string, number | undefined>, fresh = true) {
  const item: React.ComponentProps<typeof HostMetrics>["item"] = {
    device: undefined, advisory: undefined, softwareAudit: null,
    id: "agent-test", name: "test", source: "Agent", fresh, tags: [], status: "", received: 1,
    host: { security, values: {}, disk: "", interface: "" }, logEvidence: true,
  };
  return renderToStaticMarkup(createElement(HostMetrics, { item })).replace(/<[^>]+>/g, "");
}
it("separates recent thresholds, partial coverage and historical logs", () => {
  const page = render({ ...complete, tempPid: undefined, sshFailures: 8 });
  expect(page).not.toContain("0 项待核实");
  expect(page).toContain("已采集项均未达到告警阈值");
  expect(page).toContain("未采集 1 项");
  expect(page).toContain("SSH 认证失败 8 次");
  expect(page).toContain("10 次触发");
  expect(page).toContain("历史告警留证");
});
it("does not claim a clean result for stale or empty snapshots", () => {
  expect(render({})).toContain("暂无可用检测数据");
  expect(render(complete, false)).toContain("快照已过期");
  expect(render({ ...complete, sshFailures: 10 })).toContain("1 项达到告警阈值");
  expect(render(complete)).toContain("本次采样未发现异常");
});

it("shows Windows event coverage and fixed drives without Linux-only controls",()=>{
  const item: React.ComponentProps<typeof HostMetrics>["item"]={
    device:undefined,advisory:undefined,softwareAudit:null,id:"agent-win",name:"win",source:"Agent",fresh:true,
    tags:[],status:"",received:1,logEvidence:false,
    host:{osId:"windows",disk:"C:",interface:"Ethernet",values:{processes:85,rootTotal:2048,rootUsed:256},
      mounts:[{path:"D:",total:8192}],windowsEvents:{failedLogons:null,systemErrors:{count:0},
        applicationErrors:{count:256,recent:[{id:1000,provider:"Example",at:"2026-12-27T05:00:00Z"}]}}},
  };
  const html=renderToStaticMarkup(createElement(HostMetrics,{item})).replace(/<[^>]+>/g,"");
  expect(html).toContain("不可读，请检查权限");
  expect(html).toContain("系统 · 严重和错误0 次");
  expect(html).toContain("≥ 256 次");
  expect(html).toContain("Example · ID 1000");
  expect(html).toContain("D:");
  expect(html).not.toMatch(/根文件系统|SSH 认证|系统负载/);
});
