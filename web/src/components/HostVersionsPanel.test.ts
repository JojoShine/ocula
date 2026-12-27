import React, { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { afterAll, expect, it, vi } from "vitest";
import { summarizeHostAdvisories, hostSoftwareAuditSchema, type SoftwareComponent } from "@/lib/host-advisories";
import { HostSoftwareCard } from "./HostVersionsPanel";

vi.stubGlobal("React", React);
afterAll(() => vi.unstubAllGlobals());

function render(components: SoftwareComponent[], count: number) {
  const audit = hostSoftwareAuditSchema.parse({ auditedAt: "2026-12-26", components });
  const summary = summarizeHostAdvisories({}, audit, new Date("2026-12-26"), {
    version: "test", updatedAt: "2026-12-26", sources: [],
    cves: Array.from({ length: count }, (_, i) => ({
      component: "nginx", cveId: "CVE-2026-" + (1000 + i), kev: i === 0,
      severity: i === 0 ? "medium" : "critical", title: "测试漏洞", summary: "测试说明",
      fixedVersion: "1.28.3", ranges: [{ maxExclusive: "1.28.3" }],
    })),
  });
  return renderToStaticMarkup(createElement(HostSoftwareCard, { hostId: "ssh-test", summary, onAudited: () => {} }));
}

it("collapses a version before pagination and counts all matches across detail pages", () => {
  const html = render([{ name: "nginx", version: "1.28.1", source: "host" }], 99);
  expect(html).toContain("1 组升级提醒");
  expect(html).toContain("99 条 CVE");
  expect(html).toContain("严重");
  expect(html).toContain("在野利用");
  expect(html).toContain('aria-expanded="false"');
  expect(html).not.toContain("测试说明");
  expect(html).not.toContain("漏洞与升级建议分页");
});

it("combines lifecycle and CVE records but separates versions, packages and containers", () => {
  const html = render([
    { name: "nginx", version: "1.20.1", source: "host", running: true },
    { name: "nginx", version: "1.20.2", source: "host" },
    { name: "nginx", version: "1.20.1", source: "package" },
    { name: "nginx", version: "1.20.1", source: "container", detail: "A" },
    { name: "nginx", version: "1.20.1", source: "container", detail: "B" },
  ], 2);
  expect(html).toContain("5 组升级提醒");
  expect(html.match(/2 条 CVE · 1 条升级建议/g)).toHaveLength(5);
});

it("keeps vendor evidence accessible even when all candidates are excluded", () => {
  const summary = summarizeHostAdvisories({}, null);
  summary.vendorExclusions = [{ component: "curl", version: "7.29.0-59.el7_9.2", cveId: "CVE-2020-8177", basis: "CESA-2020:5002" }];
  const html = renderToStaticMarkup(createElement(HostSoftwareCard, { hostId: "ssh-test", summary, onAudited: () => {} }));
  expect(html).toContain("厂商公告核对 · 已排除 1 条");
  expect(html).toContain("curl 7.29.0-59.el7_9.2 · CVE-2020-8177 · CESA-2020:5002");
  expect(html).not.toContain("组升级提醒");
});
