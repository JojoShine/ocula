import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { afterEach, expect, it, vi } from "vitest";
import RootLayout from "./layout";
import { initialThemeScript, toggleTheme } from "@/lib/theme";

afterEach(() => vi.unstubAllGlobals());

it("renders dark HTML and restores the preference before the body", () => {
  const html = renderToStaticMarkup(createElement(RootLayout, { children: "loading" }));
  expect(html).toMatch(/<html[^>]*class="dark"/);
  expect(html.split("<body")[0]).toContain(`<script>${initialThemeScript}</script>`);
});

it("saves user changes and keeps switching when storage is blocked", () => {
  const toggle = vi.fn().mockReturnValueOnce(false).mockReturnValueOnce(true);
  const setItem = vi.fn();
  vi.stubGlobal("document", { documentElement: { classList: { toggle } } });
  vi.stubGlobal("localStorage", { setItem });
  toggleTheme();
  expect(setItem).toHaveBeenCalledWith("ocula-theme", "light");
  setItem.mockImplementation(() => { throw new Error("storage blocked"); });
  toggleTheme();
  expect(toggle).toHaveBeenCalledWith("dark");
  expect(setItem).toHaveBeenCalledWith("ocula-theme", "dark");
});
