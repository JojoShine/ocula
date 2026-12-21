import React from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { feedNames, providers } from "@/lib/alert-providers";
import { LogSourcesPanel } from "./LogSourcesPanel";
import { CollectorsTab } from "./CollectorsTab";
import { ExternalAlertsPanel } from "./ExternalAlertsPanel";

describe("collection navigation", () => {
  beforeEach(() => { vi.stubGlobal("React", React); });
  afterEach(() => { vi.unstubAllGlobals(); });

  it("keeps source management and knowledge out of the primary tabs", () => {
    const html = renderToStaticMarkup(React.createElement(CollectorsTab, {}));
    for (const name of ["HAR 离线导入", "规则库与白名单", "被动检测"]) {
      expect(html).toContain(name);
    }
    const tabs=html.split("</div>")[0];
    expect(tabs).not.toMatch(/日志源|外部规则源|漏洞知识库|知识目录|检测引擎管理|第三方告警/);
    const engines=renderToStaticMarkup(React.createElement(CollectorsTab,{engines:true}));
    expect(engines).toContain("第三方告警");
    expect(engines).toContain("各引擎检测范围、规则数与命中情况");
    for (const name of Object.values(feedNames)) expect(engines).toContain(name);
    expect(engines).toContain("ZAP 统计插件声明的被动扫描器");
    expect(engines).not.toContain("HAR 离线导入");
    const agents=renderToStaticMarkup(React.createElement(CollectorsTab, {management:true}));
    expect(agents).toContain("日志源");
    expect(agents).toContain("采集质量");
  });

  it("explains log coverage before a node is selected without an upgrade prompt",()=>{
    const html=renderToStaticMarkup(React.createElement(LogSourcesPanel,{agents:[],loading:false,onRefresh:()=>{}}));
    expect(html).toContain("补充端口采集");
    expect(html).not.toMatch(/0\.3\.0|验证日志源|发现日志/);
  });

  it("offers every alert source as a button with a single active selection", () => {
    const html = renderToStaticMarkup(React.createElement(ExternalAlertsPanel, {}));
    const group = html.match(/role="group" aria-label="告警来源"[^>]*>(.*?)<\/div>/s)?.[1] ?? "";
    expect(group.match(/<button /g)).toHaveLength(providers.length);
    expect(group.match(/aria-pressed="true"/g)).toHaveLength(1);
    expect(group.match(/待研判/g)).toHaveLength(providers.length);
    for (const provider of providers) expect(group).toContain(feedNames[provider]);
  });
});
