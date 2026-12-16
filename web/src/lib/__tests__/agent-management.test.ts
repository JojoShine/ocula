import { expect, it } from "vitest";
import { collectionHealth, versionState, heartbeatStats } from "../agent-management";
import { GET as install } from "@/app/api/v1/agents/install.sh/route";

it("orders releases numerically and never suggests downgrades or guessing missing versions",()=>{
  expect(versionState("0.2.9","0.2.10")).toBe("可升级");
  expect(versionState("v1.2.3","1.2.3")).toBe("已是当前版本");
  expect(versionState("1.0.0","0.9.9")).toBe("高于安装包");
  expect(versionState(null,"0.2.9")).toBe("版本未知");
  expect(versionState("0.2.9",null)).toBe("版本未知");
});

it("distinguishes counter increases, reset, idle, missing samples and delayed heartbeats",()=>{
  const now=1800000000000;
  const stats={queued:0,sentEvents:2,droppedCount:1,failedBatches:2,uptimeSec:100};
  const agent={status:"active",online:true,mode:"proxy",statsJson:heartbeatStats(stats,null,now)};
  expect(collectionHealth(agent,now).state).toBe("需关注");
  const next=heartbeatStats({...stats,sentEvents:4},agent.statsJson,now+10000);
  expect(collectionHealth({...agent,statsJson:next},now+10000).state).toBe("正常");
  expect(collectionHealth({...agent,statsJson:next},now+150000).state).toBe("数据不足");
  const reset=heartbeatStats({...stats,uptimeSec:1,sentEvents:0,failedBatches:0,droppedCount:0},next,now+20000);
  expect(collectionHealth({...agent,statsJson:reset},now+20000).state).toBe("暂无流量");
  expect(collectionHealth({...agent,statsJson:null},now).state).toBe("数据不足");
  expect(collectionHealth({...agent,online:false},now).state).toBe("离线");
  expect(collectionHealth({...agent,status:"revoked"},now).state).toBe("已吊销");
  expect(collectionHealth({...agent,mode:"logs",statsJson:{...next,logCollection:{state:"retrying"}}},now+10000).state).toBe("需关注");
});

it("offers a downloadable token-free installer with a runtime prompt without accepting an empty personalized token",async()=>{
  const path="https://example.test/api/v1/agents/install.sh";
  expect((await install(new Request(path))).status).toBe(400);
  const res=await install(new Request(path+"?template=1"));
  expect(res.status).toBe(200);
  const script=await res.text();
  expect(script).toContain("read -r");
  expect(script).toContain("/dev/tty");
  expect(script).not.toContain("ocula_agt_");
});
