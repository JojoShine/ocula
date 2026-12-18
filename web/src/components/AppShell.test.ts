import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { AppShell, type AppShellProps } from "./AppShell";

function shell(props: Partial<AppShellProps> = {}) {
  return renderToStaticMarkup(createElement(AppShell, {
    activeTab: "health", username: "test", children: null,
    onTabChange: () => {}, onLogout: () => {}, ...props,
  }));
}

function navigation(props: Partial<AppShellProps> = {}) {
  return shell(props).match(/<nav\b[^>]*>([\s\S]*?)<\/nav>/)?.[1] ?? "";
}

describe("console navigation", () => {
  it("opens the guide inside the console for admins and members", () => {
    for (const role of [undefined, "ops"]) {
      const html = shell({ role });
      expect(html).toMatch(/<button[^>]*aria-label="操作指南"[^>]*aria-haspopup="dialog"/);
      expect(html).toMatch(/<dialog[^>]*aria-label="操作指南"/);
      expect(html).not.toContain("github.com");
    }
  });

  it("keeps five work areas and settings flat, with notifications in the header", () => {
    const props = {activeTab:"agents", badges:{inbox:4, facts:120}} as const;
    const nav = navigation(props);
    expect(nav.match(/<button\b/g)).toHaveLength(6);
    expect(nav.match(/aria-expanded="false"/g)).toHaveLength(5);
    expect(nav).not.toMatch(/我的通知|风险事实|Agent 管理/);
    expect(nav.match(/aria-current="page"/g)).toHaveLength(1);
    for (const name of ["工作台","事件中心","业务系统","资产中心","安全分析","设置"]) expect(nav).toContain(name);
    const html=shell(props);
    expect(html).toContain("我的通知 4");
    expect(html).not.toContain("采集与规则");
    expect(shell({activeTab:"collectors"})).toContain("采集与规则");
    expect(html).not.toContain("攻击记录");
  });

  it("shows only the active page title without a second navigation row",()=>{
    const security=shell({activeTab:"attack-events"});
    expect(security.match(/<nav\b/g)).toHaveLength(1);
    expect(security).not.toContain("风险发现");
    expect(security).toContain("攻击记录");
    expect(security).not.toContain("采集与规则");
    expect(security).not.toContain("告警明细");
    expect(shell({activeTab:"incidents"})).toContain("业务事件");
    expect(shell({activeTab:"alerts"})).toContain("告警明细");
    expect(shell({activeTab:"health"})).not.toContain("告警明细");
  });

  it("keeps the two member pages directly accessible without admin search or badges", () => {
    const nav = navigation({ role: "ops", activeTab: "incidents", badges: { facts: 88, inbox: 9 } });
    expect(nav.match(/<button\b/g)).toHaveLength(2);
    expect(nav).toContain("事件中心");
    expect(nav).toContain("我的通知");
    expect(shell({role:"ops",activeTab:"incidents"})).not.toContain("告警明细");
    expect(nav).toContain(">9<");
    expect(nav).not.toMatch(/设置|Agent 管理|搜索菜单|风险发现|>88</);
  });
});

it("limits the demo menu and marks it read-only without granting extra member access", () => {
  const demoTabs = ["health", "overview", "network"] as const;
  const html = shell({demoTabs});
  expect(html).toContain("只读访客");
  expect(html).toContain("退出演示");
  expect(html).not.toMatch(/协作成员|设置|退出登录/);
  expect(navigation({demoTabs,role:"ops"})).not.toContain("业务总览");
});
