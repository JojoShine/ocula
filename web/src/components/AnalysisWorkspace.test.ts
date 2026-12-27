import React from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { afterEach,beforeEach,expect,it,vi } from "vitest";
import { AnalysisWorkspace } from "./AnalysisWorkspace";

beforeEach(()=>{vi.stubGlobal("React",React);});
afterEach(()=>vi.unstubAllGlobals());

it("separates behavior from outbound traffic and keeps secondary tools contextual",()=>{
  const render=(tab:"behavior"|"network"|"observations"|"baselines")=>renderToStaticMarkup(React.createElement(AnalysisWorkspace,{
    tab,username:"test",navigate:()=>{},onFact:()=>{},onConfigure:()=>{},
  }));
  const behavior=render("behavior");
  for(const name of ["API 行为","用户画像","敏感数据行为","行为基线","流量分类"])expect(behavior).toContain(name);
  expect(behavior).not.toMatch(/异常外联|外联白名单|标记规则|关联质量/);
  const overview=render("network");
  expect(overview).toContain('aria-label="网络流量视图"');
  expect(overview).toMatch(/aria-pressed="true"[^>]*>流量概览/);
  const outbound=render("observations");
  expect(outbound).toMatch(/aria-pressed="true"[^>]*>异常外联/);
  for(const name of ["异常外联","外联记录","通信拓扑","外联白名单"])expect(outbound).toContain(name);
  expect(outbound).not.toMatch(/API 行为|用户画像|关联质量/);
  expect(render("baselines")).toMatch(/aria-pressed="true"[^>]*>行为基线/);
});
