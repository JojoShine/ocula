import { describe, expect, it } from "vitest";
import { GET } from "./route";

describe("built-in guide", () => {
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
