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
