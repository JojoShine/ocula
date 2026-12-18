import { describe, expect, it } from "vitest";
import { GET } from "./route";

describe("built-in guide", () => {
  it("puts setup and coverage before daily tasks, with a link to each setup step", async () => {
    const chapters: { group: string; label: string; value: string; content: string }[] = await (await GET()).json();
    const start = chapters.slice(0, chapters.findIndex(c => c.group === "日常操作"));
    expect(start.every(c => c.group === "首次使用")).toBe(true);
    expect(start.map(c => c.label)).toEqual([
      "空机准备与首次登录", "系统覆盖范围与工作原理", "安装统一 Agent", "接入访问日志",
      "接入外部规则与告警", "部署第三方检测引擎", "按场景选择操作流程",
    ]);
    for (const { value } of start.slice(1)) {
      expect(start[0].content).toContain("(#" + value.split("#")[1] + ")");
    }
    expect(start[0].content).toContain("(Quick-Start.md)");
  });

  it("keeps daily follow-ups linked from the daily overview", async () => {
    const chapters: { value: string; content: string }[] = await (await GET()).json();
    const daily = chapters.filter(c => c.value.startsWith("Quick-Start.md#"));
    expect(daily.map(c => c.value)).toEqual(expect.arrayContaining([
      "Quick-Start.md#怎样查看网络会话？", "Quick-Start.md#有访问记录为什么没有正文？",
    ]));
    expect(daily.find(c => c.value.includes("网络会话"))?.content).toContain("一键开启三项");
    expect(daily.find(c => c.value.includes("正文"))?.content).toContain("只看有报文的访问");
    for (const { value } of daily.slice(1)) {
      expect(daily[0].content).toContain("(#" + value.split("#")[1] + ")");
    }
  });

  it("keeps every chapter and cross-document link reachable in the reader", async () => {
    const chapters: { value: string; content: string }[] = await (await GET()).json();
    const keys = new Set(chapters.map(c => c.value));
    expect(keys.size).toBe(chapters.length);
    expect(keys.has("User-Guide.md")).toBe(true);
    for (const { content, value } of chapters) {
      expect(content.trim().split("\n").length).toBeGreaterThan(1);
      for (const [, href] of content.matchAll(/(?<!!)\[[^\]]+\]\(([^)]+)\)/g)) {
        if (href.startsWith("../")) continue;
        const target = href.startsWith("#") ? value.split("#")[0] + href : href;
        expect(chapters.some(c => c.value === target || c.value.startsWith(target + "#")), href).toBe(true);
      }
    }
  });
});
