import React from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { feedNames, providers } from "@/lib/alert-providers";
import { CollectorsTab } from "./CollectorsTab";
import { ExternalAlertsPanel } from "./ExternalAlertsPanel";

describe("collection navigation", () => {
  beforeEach(() => { vi.stubGlobal("React", React); });
  afterEach(() => { vi.unstubAllGlobals(); });

  it("keeps source management and knowledge out of the primary tabs", () => {
    const html = renderToStaticMarkup(React.createElement(CollectorsTab, {}));
    for (const name of ["日志源", "HAR 离线导入", "规则库与白名单", "被动检测", "检测引擎管理", "第三方告警"]) {
      expect(html).toContain(name);
    }
    expect(html).not.toMatch(/外部规则源|漏洞知识库|知识目录/);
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
