import { readFile } from "node:fs/promises";
import postcss from "postcss";
import tailwindcss from "tailwindcss";
import { expect, it } from "vitest";
import config from "../../tailwind.config";

it("keeps the shell, theme toggle and button reset readable without :is() or :where()", async () => {
  const from = new URL("./globals.css", import.meta.url);
  const source = await readFile(from, "utf8");
  const { root } = await postcss([tailwindcss({
    ...config,
    content: [{ raw: "dark:bg-slate-950 dark:hidden dark:inline-flex dark:text-slate-100" }],
  })]).process(source, { from: from.pathname });

  const rules = new Map<string, Set<string>>();
  root.walkRules(rule => {
    // Older engines discard the entire selector list if one selector is unsupported.
    if (/:(?:is|where)\(/.test(rule.selector)) return;
    for (const selector of rule.selectors) {
      const declarations = rules.get(selector) ?? new Set<string>();
      rule.walkDecls(decl => { declarations.add(decl.prop + ": " + decl.value); });
      rules.set(selector, declarations);
    }
  });
  expect(rules.get(".dark .dark\\:hidden")).toContain("display: none");
  expect(rules.get(".dark .dark\\:inline-flex")).toContain("display: inline-flex");
  expect(rules.has(".dark .dark\\:bg-slate-950")).toBe(true);
  expect(rules.has(".dark .dark\\:text-slate-100")).toBe(true);
  expect(rules.get("button")).toContain("background-color: transparent");
});
