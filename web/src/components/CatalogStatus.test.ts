import React, { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { afterAll, expect, it, vi } from "vitest";
import { CatalogStatus } from "./CatalogStatus";

vi.stubGlobal("React", React);
afterAll(() => vi.unstubAllGlobals());

const cve = {
  autoSync: true, syncIntervalHours: 24, lastSyncAt: "2026-12-27T06:28:27Z",
  lastSyncStatus: "partial", lastSyncError: "NVD minio 触发限流 (HTTP 429)", lastSyncDetails: null,
};

it("keeps legacy warnings visible without inferring per-source success from the merged catalog", () => {
  const html = renderToStaticMarkup(createElement(CatalogStatus, { cve }));
  for (const label of ["NVD", "OSV", "CISA KEV", "部分成功", "429", "暂无分项记录"]) expect(html).toContain(label);
  expect(html).not.toContain("0 条规则");
});

it("distinguishes a skipped OSV check from a zero-result query", () => {
  const render = (queried: number) => renderToStaticMarkup(createElement(CatalogStatus, { cve: {
    ...cve, lastSyncDetails: {
      nvd: { completed: 15, total: 16, rules: 840 },
      osv: { queried, rules: 0, error: null },
      cisa: { version: "v1", entries: 1024, error: null },
    },
  } }));
  expect(render(0)).toContain("无适用版本");
  const html = render(1);
  for (const label of ["15/16", "840 条规则", "已查 1 个版本", "0 条规则", "1024 条清单记录"]) expect(html).toContain(label);
});

it("only offers immediate sync to admins", () => {
  const render = (admin: boolean) => renderToStaticMarkup(createElement(CatalogStatus, { cve, admin }));
  expect(render(true)).toContain("立即同步");
  expect(render(false)).not.toContain("立即同步");
});
