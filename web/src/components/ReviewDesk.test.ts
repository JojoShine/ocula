import React, {createElement} from "react";
import {renderToStaticMarkup} from "react-dom/server";
import {afterAll,expect,it,vi} from "vitest";
import {domains} from "@/lib/review";
import {ReviewDesk} from "./ReviewDesk";

vi.stubGlobal("React",React);
afterAll(()=>vi.unstubAllGlobals());

it.each([false,true])("exposes every security category and preserves the host shortcut (hostView=%s)",hostView=>{
  const html=renderToStaticMarkup(createElement(ReviewDesk,{go:()=>{},hostView}));
  expect(html).toContain('role="tablist" aria-label="安全分类"');
  expect(html.match(/role="tab"/g)).toHaveLength(6);
  for(const label of ["全部安全分类",...Object.values(domains)])expect(html).toContain(label);
  expect(html.match(/aria-selected="true"/g)).toHaveLength(1);
  expect(html).toContain('aria-labelledby="review-domain-'+(hostView?"host":"all")+'"');
});
