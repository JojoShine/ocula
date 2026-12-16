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

  it("shows six groups with only the active section expanded", () => {
    const nav = navigation({ activeTab: "agents", badges: { inbox: 4, facts: 120 } });
    expect(nav.match(/aria-expanded="false"/g)).toHaveLength(5);
    expect(nav.match(/aria-expanded="true"/g)).toHaveLength(1);
    expect(nav).toMatch(/aria-expanded="true"[^>]*>[\s\S]*?系统管理/);
    expect(nav.match(/aria-current="page"/g)).toHaveLength(1);
    expect(nav).toContain("Agent 管理");
    expect(nav).toContain("我的通知 4");
    expect(nav).toContain("风险事实 120");
  });

  it("keeps the two member pages directly accessible without admin search or badges", () => {
    const nav = navigation({ role: "ops", activeTab: "incidents", badges: { facts: 88, inbox: 9 } });
    expect(nav.match(/<button\b/g)).toHaveLength(2);
    expect(nav).toContain("事件中心");
    expect(nav).toContain("我的通知");
    expect(nav).toContain(">9<");
    expect(nav).not.toMatch(/系统管理|Agent 管理|搜索菜单|风险事实|>88</);
  });
});

it("limits the demo menu and marks it read-only without granting extra member access", () => {
  const demoTabs = ["health", "overview", "network"] as const;
  const html = shell({demoTabs});
  expect(html).toContain("只读访客");
  expect(html).toContain("退出演示");
  expect(html).not.toMatch(/成员管理|系统管理|退出登录/);
  expect(navigation({demoTabs,role:"ops"})).not.toContain("业务总览");
});
