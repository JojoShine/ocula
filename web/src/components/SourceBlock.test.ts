import React,{createElement} from "react";
import {renderToStaticMarkup} from "react-dom/server";
import {afterAll,expect,it,vi} from "vitest";
import {SourceBlock} from "./SourceBlock";

vi.stubGlobal("React",React);
afterAll(()=>vi.unstubAllGlobals());
const {sites}=vi.hoisted(()=>({sites:vi.fn()}));
vi.mock("./useGuardSites",()=>({useGuardSites:sites}));

const source={host:"app.test",ip:"8.8.4.4",mode:"both" as const};
const site={host:source.host,online:true,synced:true};
const entry={ip:source.ip,mode:"both",until:"2030-06-01T12:00:00Z"};
function render(overrides={},policy=entry){
  sites.mockReturnValue({sites:[{...site,entries:[policy],...overrides}]});
  return renderToStaticMarkup(createElement(SourceBlock,{source,reason:"test"}));
}

it("replaces repeat actions with the acknowledged scope and expiry",()=>{
  const html=render();
  expect(html).toContain("已封禁");
  expect(html).toContain("Nginx + 防火墙");
  expect(html).toContain("2030-06");
  expect(html).not.toContain("<button");
  expect(render({synced:false,nginxSynced:true},{...entry,mode:"nginx"})).toContain("已封禁");
});

it("keeps unconfirmed, partial, offline and allowed states distinct",()=>{
  for(const [html,label] of [
    [render({synced:false}),"等待同步"],
    [render({synced:false,nginxSynced:true}),"防火墙待确认"],
    [render({online:false}),"入口离线"],
    [render({},{...entry,mode:"allow"}),"白名单"],
  ]){
    expect(html).toContain(label);
    expect(html).not.toContain("<button");
  }
});

it("does not treat another IP or site as a local block",()=>{
  expect(render({},{...entry,ip:"8.8.8.8"})).toContain("<button");
  sites.mockReturnValue({sites:[{...site,entries:[]},{...site,host:"other.test",entries:[entry]}]});
  const html=renderToStaticMarkup(createElement(SourceBlock,{source,reason:"test"}));
  expect(html).toContain("other.test");
  expect(html).toContain("<button");
});

it("labels manual marks only for the matching unmanaged site and address",()=>{
  const mark={host:source.host,ip:source.ip,blocked:true};
  const html=()=>renderToStaticMarkup(createElement(SourceBlock,{source,reason:"test"}));
  sites.mockReturnValue({sites:[],marks:[mark]});
  expect(html()).toContain("手动 · 已封禁");
  sites.mockReturnValue({sites:[],marks:[{...mark,blocked:false}]});
  expect(html()).toContain("手动 · 未封禁");
  sites.mockReturnValue({sites:[],marks:[{...mark,host:"else.test"}]});
  expect(html()).toContain("手动标记封禁状态");
  sites.mockReturnValue({sites:[{...site,entries:[]}],marks:[mark]});
  expect(html()).not.toContain("手动");
});

it("uses the entry receipt while an unrelated address awaits synchronization",()=>{
  const confirmed={...entry,synced:true,nginxSynced:true};
  const nginxOnly={...entry,synced:false,nginxSynced:true};
  const pending={...entry,synced:false,nginxSynced:false};
  expect(render({synced:false,nginxSynced:false},confirmed)).toContain("已封禁");
  expect(render({synced:false,nginxSynced:false},nginxOnly)).toContain("防火墙待确认");
  expect(render({synced:true},pending)).toContain("等待同步");
  expect(render({online:false},confirmed)).toContain("入口离线");
});
