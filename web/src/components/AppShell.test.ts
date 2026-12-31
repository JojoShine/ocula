import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { WorkbenchHeading } from "./WorkbenchHeading";
import { AppShell, availableItems, type AppShellProps } from "./AppShell";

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

  it("keeps five primary menus, with notifications in the header", () => {
    const props = {activeTab:"agents", badges:{inbox:4, facts:120}} as const;
    const nav = navigation(props);
    expect(nav.match(/<button\b/g)).toHaveLength(5);
    expect(nav.match(/aria-expanded="false"/g)).toHaveLength(4);
    expect(nav).not.toMatch(/我的通知|风险事实|Agent 管理/);
    expect(nav.match(/aria-current="page"/g)).toHaveLength(1);
    for (const name of ["工作台","事件中心","资产中心","安全分析","系统设置"]) expect(nav).toContain(name);
    const html=shell(props);
    expect(html).toContain("我的通知 4");
    expect(html).not.toContain("检测规则");
    expect(shell({activeTab:"collectors"})).toContain("检测规则");
    expect(html).not.toContain("攻击分析");
  });

  it("groups attack records under risk review and describes each destination",()=>{
    const security=shell({activeTab:"attack-events"});
    expect(security.match(/<nav\b/g)).toHaveLength(1);
    expect(security).toContain(">风险研判</h1>");
    expect(security).toContain('aria-label="风险研判视图"');
    expect(security).toContain("攻击记录");
    expect(security).not.toContain("攻击分析");
    for(const item of availableItems({},true)){
      const page=shell({activeTab:item.id,children:item.id==="health"?createElement(WorkbenchHeading,{title:item.label,children:null}):null});
      expect(page.match(/<h1\b/g)).toHaveLength(1);
      expect(page).toContain(item.purpose);
      expect(item.purpose.length).toBeGreaterThan(8);
    }
    expect(shell({role:"reset"})).not.toContain("综合看板");
    expect(security).not.toContain("检测规则");
    expect(security).not.toContain("告警明细");
    expect(shell({activeTab:"incidents"})).toContain("业务事件");
    expect(shell({activeTab:"alerts"})).toContain("告警明细");
    expect(shell({activeTab:"health"})).not.toContain("告警明细");
  });

  it("keeps the two member pages directly accessible without admin search or badges", () => {
    const nav = navigation({ role: "ops", activeTab: "incidents", badges: { facts: 88, inbox: 9 } });
    expect(nav.match(/<button\b/g)).toHaveLength(2);
    expect(nav).toContain("我的事件");
    expect(nav).toContain("我的通知");
    expect(shell({role:"ops",activeTab:"incidents"})).not.toContain("告警明细");
    expect(nav).toContain(">9<");
    expect(nav).not.toMatch(/设置|Agent 管理|搜索菜单|风险研判|>88</);
  });
});

it("limits the demo menu and marks it read-only without granting extra member access", () => {
  const demoTabs = ["health", "facts", "network"] as const;
  const html = shell({demoTabs});
  const fullDemo={demoTabs:["devices","network","observations","facts","attack-events","attack-attempts"] as const};
  expect(availableItems(fullDemo).map(item=>item.id)).toEqual(["devices","facts"]);
  expect(availableItems(fullDemo,true)).toHaveLength(6);
  expect(shell({...fullDemo,activeTab:"attack-events"})).toContain('aria-label="风险研判视图"');
  expect(html).toContain("只读访客");
  expect(html).toContain("退出演示");
  expect(html).not.toMatch(/账号与权限|设置|退出登录/);
  expect(navigation({demoTabs,role:"ops"})).not.toContain("业务总览");
});

it("exposes a dedicated third-party alert destination, preserving drill-down search and permissions",()=>{
  const items=availableItems({});
  const group=(name:string)=>items.filter(i=>i.group===name).map(i=>i.label);
  expect(group("事件中心")).toEqual(["业务事件","告警明细"]);
  expect(group("安全分析")).toEqual(["风险研判","行为分析","东西向流量","第三方告警","IP 封禁","检测规则"]);
  expect(availableItems({role:"ops"},true).some(i=>i.id==="external-alerts")).toBe(false);
  expect(availableItems({role:"ops"},true).some(i=>i.id==="ip-guard")).toBe(false);
  expect(group("资产中心")).toEqual(["业务系统","API 资产","主机设备","服务监控","主动自查"]);
  expect(group("系统设置")).toEqual(["Agent 管理","检测引擎","账号与权限"]);
  for(const id of ["graph","baselines","topology","field-review","network","observations","attack-events","attack-attempts"] as const){
    expect(items.some(i=>i.id===id)).toBe(false);
    expect(availableItems({},true).some(i=>i.id===id)).toBe(true);
    expect(availableItems({role:"ops"},true).some(i=>i.id===id)).toBe(false);
    expect(navigation({activeTab:id}).match(/aria-current="page"/g)).toHaveLength(1);
  }
});

it("presents service availability without an SNMP entry",()=>{
  const menu=availableItems({},true);
  expect(menu.find(item=>item.id==="monitors")?.label).toBe("服务监控");
  expect(JSON.stringify(menu)).not.toContain("SNMP");
});

it("keeps the asset parent highlighted on nested views",()=>{
  for(const [id,title] of [["topology","业务系统"],["field-review","API 资产"],["network","主机设备"],["observations","主机设备"]] as const){
    expect(navigation({activeTab:id})).toMatch(/<button[^>]*aria-current="page"[^>]*>资产中心/);
    expect(shell({activeTab:id})).toContain(">"+title+"</h1>");
  }
});

it("keeps one dashboard in navigation and search",()=>{
  const items=availableItems({},true);
  expect(items.filter(i=>i.group==="工作台" && i.id!=="inbox").map(i=>i.id)).toEqual(["health"]);
  expect(JSON.stringify(items)).not.toContain("安全态势");
});


it("restricts temporary sessions and gives read-only viewers full navigation except members/inbox",()=>{
  expect(availableItems({role:"reset"})).toEqual([]);
  const viewerIds = availableItems({role:"viewer"}).map(item=>item.id);
  const adminIds = availableItems({}).map(item=>item.id);
  expect(viewerIds).not.toContain("members");
  expect(viewerIds).not.toContain("inbox");
  expect(viewerIds.sort()).toEqual(adminIds.filter(id=>id!=="members" && id!=="inbox").sort());
});
