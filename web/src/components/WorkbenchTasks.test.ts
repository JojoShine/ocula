import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { expect, it } from "vitest";
import { healthPage } from "@/lib/business-health";
import { WorkbenchBoard } from "./WorkbenchBoard";
import { WorkbenchTasks, RecentChanges, type Brief } from "./WorkbenchTasks";

const empty:Brief={tasks:[],total:0,unlinked:0,newApis:0,attacks:12,blocked:12,impacts:0};
const props={go:()=>{},open:()=>{}};

it("keeps blocked attempts out of the queue without hiding unlinked alerts",()=>{
  const data={...empty,unlinked:3};
  const html=renderToStaticMarkup(createElement(WorkbenchTasks,{...props,data}));
  expect(html).toContain("暂无未结业务事件");
  expect(html).toContain("3 条进行中的告警尚未关联事件");
  expect(html).not.toContain("攻击记录");
  const changes=renderToStaticMarkup(createElement(RecentChanges,{...props,data}));
  expect(changes).toContain("已拦截 12 条");
  expect(changes).toContain("风险研判");
  expect(changes).not.toContain("安全态势");
});

it("prioritizes confirmed findings and observed impacts separately",()=>{
  const data={...empty,confirmed:4,impacts:1};
  const html=renderToStaticMarkup(createElement(WorkbenchTasks,{...props,data}));
  expect(html).toContain("已确认漏洞 · 待修复 4 条");
  expect(html).toContain("已证实影响的攻击 · 近 24 小时 1 条");
});

it("distinguishes recovery observation from ongoing impact",()=>{
  const task={id:"case",businessName:"业务",importance:"核心",stage:"watching",assignee:null,
    openedAt:"2026-01-01",endedAt:"2026-01-02",title:"服务异常",severity:"high",uncertain:false};
  const html=renderToStaticMarkup(createElement(WorkbenchTasks,{...props,data:{...empty,tasks:[task],total:1}}));
  expect(html).toContain("恢复观察");
  expect(html).toContain("信号已结束");
  expect(html).not.toContain("持续");
});

it.each([0,2])("shows only %i confirmed outstanding vulnerabilities on the main card",confirmed=>{
  const data=healthPage({at:Date.now(),systems:[]},1,10,"","");
  const brief={...empty,confirmed,reviewCount:30,risks:30,impacts:5,
    categories:{confirmed,potential:4,vulnerabilities:confirmed+4,data:8,hardening:9,attack:3}};
  const html=renderToStaticMarkup(createElement(WorkbenchBoard,{
    data,brief,demo:false,go:()=>{},filter:()=>{},task:()=>{},open:()=>{},
  }));
  expect(html).toContain("待修复漏洞</span><strong>"+confirmed+"</strong>");
  expect(html).toContain("待研判线索 <b>30</b>");
});
