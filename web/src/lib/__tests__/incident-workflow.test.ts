import { expect, it } from "vitest";
import { createSessionToken, getAdminCredentials } from "../auth";
import { requireAdminSession } from "../api-auth";
import { permissions, trafficRecovered, continuous, command, webhookBody } from "../incident-workflow";

it("never accepts a member cookie on administrative routes, even after an admin rename",()=>{
  const token=createSessionToken(getAdminCredentials().username,3600,Date.now(),{memberId:"member",revision:2});
  expect(requireAdminSession(new Request("https://unit.test",{headers:{cookie:"ocula_session="+token}})).ok).toBe(false);
});

it("separates dispatch, claim, observation and final review",()=>{
  const user={username:"dev",role:"developer"};
  const pending={stage:"pending",assignee:null,endedAt:null,verifiedAt:null};
  expect(permissions(user,pending)).toEqual([]);
  expect(permissions(user,{...pending,assignee:"dev"})).toEqual(["claim"]);
  expect(permissions(user,{...pending,assignee:"other"})).toEqual([]);
  expect(permissions({...user,role:"owner"},pending)).not.toContain("assign");
  const working={...pending,stage:"working",assignee:"dev"};
  expect(permissions(user,working)).toEqual(["note","submitReview","suggestFalse"]);
  expect(permissions({...user,role:"viewer"},working)).toEqual([]);
  const watch={...working,endedAt:new Date(),stage:"watching"};
  expect(permissions(user,watch)).not.toContain("close");
  expect(permissions(user,{...watch,verifiedAt:new Date()})).not.toContain("close");
  expect(permissions({...user,role:"admin"},{...watch,verifiedAt:new Date()})).toContain("close");
  expect(permissions(user,{...watch,verifiedAt:new Date(Date.now()-180000)})).not.toContain("close");
  expect(permissions(user,{...watch,stage:"closed"})).toEqual([]);
});

it("reserves manual closure for administrators and requires a reason",()=>{
  const admin={username:"admin",role:"admin"};
  for (const stage of ["pending","working","watching","closed"]) {
    for (const endedAt of [null,new Date()]) {
      const item={stage,assignee:"dev",endedAt,verifiedAt:null};
      expect(permissions(admin,item).includes("manualClose")).toBe(stage!=="closed");
      for (const role of ["owner","security","ops","developer"])
        expect(permissions({role,username:"dev"},item)).not.toContain("manualClose");
    }
  }
  const cmd={id:"i",revision:2,action:"manualClose"};
  expect(command.safeParse({...cmd,body:"已交业务跟进"}).success).toBe(true);
  for (const body of [undefined,"  ","a".repeat(1501)])
    expect(command.safeParse({...cmd,body}).success).toBe(false);
});

it("requires a complete review and rule feedback on false positives",()=>{
  const data={id:"i",revision:1,action:"close",cause:"误判",resolution:"核实",followUp:"回归",falsePositive:true};
  expect(command.safeParse(data).success).toBe(false);
  expect(command.safeParse({...data,ruleFeedback:"调整路径匹配"}).success).toBe(true);
  expect(command.safeParse({...data,falsePositive:false,cause:"  "}).success).toBe(false);
});

it("requires two healthy traffic windows, rejecting bursts and missing samples",()=>{
  const ok={known:100,failures:1};
  expect(trafficRecovered([ok,ok])).toBe(true);
  expect(trafficRecovered([ok,{...ok,known:49}])).toBe(false);
  expect(trafficRecovered([{known:200,failures:7},ok])).toBe(false);
  expect(trafficRecovered([ok,{known:50,failures:4}])).toBe(false);
});

it("rejects failed and discontinuous checks including missing edges",()=>{
  const points=Array.from({length:10},(_,i)=>({at:new Date(i*60000),ok:true}));
  expect(continuous(points,600000)).toBe(true);
  expect(continuous(points.slice(0,5),600000)).toBe(false);
  expect(continuous(points.slice(4),600000)).toBe(false);
  points[4].ok=false;
  expect(continuous(points,600000)).toBe(false);
});

it("uses each robot's text envelope",()=>{
  expect(webhookBody("feishu","msg")).toEqual({msg_type:"text",content:{text:"msg"}});
  expect(webhookBody("wecom","msg")).toEqual({msgtype:"text",text:{content:"msg"}});
  expect(webhookBody("dingtalk","msg")).toEqual({msgtype:"text",text:{content:"msg"}});
});
