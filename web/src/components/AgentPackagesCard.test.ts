import React from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { AgentPackagesCard, type AgentPackagesCardProps } from "./AgentPackagesCard";

beforeEach(() => vi.stubGlobal("React", React));
afterEach(() => vi.unstubAllGlobals());

it.each(["https://console.test/ocula", "https://console.test"])("shows Windows setup for %s without exposing a token", (serverUrl) => {
  const html = renderToStaticMarkup(React.createElement<AgentPackagesCardProps>(AgentPackagesCard, {
    serverUrl, windows: true, token: "must-never-appear", unified: false,
  }));
  expect(html).toMatch(/aria-selected="true"[^>]*>Windows/);
  expect(html).toContain("ocula-windows-amd64-setup.exe");
  expect(html).toContain("一键安装");
  expect(html).toContain("一次性安装码");
  expect(html).toContain("旧版 Token");
  expect(html).toContain("更新并验证心跳");
  expect(html).toContain("config.example.json");
  expect(html).toContain(serverUrl);
  expect(html).toContain(".\\install.ps1");
  expect(html).toContain("Get-Service OculaWindows");
  expect(html).toContain("Windows 事件日志");
  expect(html).toContain("IIS 访问日志");
  expect(html).toContain("&quot;events&quot;: false");
  expect(html).toContain("&quot;iis&quot;: {}");
  expect(html).not.toMatch(/must-never-appear|占位 Token|chmod|systemctl|install\.sh/);
});

it("keeps the Linux unified guide as the default", () => {
  const html = renderToStaticMarkup(React.createElement(AgentPackagesCard));
  expect(html).toContain("--mode unified");
  expect(html).not.toContain("install.ps1");
});
