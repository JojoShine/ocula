import { describe, expect, it } from "vitest";
import { collectionPolicy, desiredPolicy, matchesMode } from "../agent-policy";
import { buildAgentConfigObject, getSshAgentService, renderInstallScript } from "../agent-deploy";
import { collectionHealth, heartbeatStats } from "../agent-management";
import { spawnSync } from "node:child_process";

describe("unified agent",()=>{
  it("isolates modes, and requires explicit network consent",()=>{
    expect(desiredPolicy(null)).toEqual({host:true,discovery:true,logs:true,network:false});
    expect(collectionPolicy.safeParse({...desiredPolicy(null),network:"true"}).success).toBe(false);
    for(const mode of ["sniff","logs","mirror","proxy","replay"]){
      expect(matchesMode("unified",mode)).toBe(false);
      expect(matchesMode(mode,"unified")).toBe(false);
    }
    expect(matchesMode("unified",undefined)).toBe(false);
    expect(matchesMode("unified","unified")).toBe(true);
  });

  it("installs a separate service with one credential and full raw HTTP capture enabled by default",()=>{
    const cfg={mode:"unified",serverUrl:"https://console.test",token:"fixture_token",iface:"eth0",ports:"8080"} as const;
    expect(buildAgentConfigObject(cfg)).toMatchObject({mode:"unified",includeEphemeralRaw:true,iface:"eth0",ports:"8080"});
    const script=renderInstallScript(cfg);
    expect(spawnSync("bash",["-n"],{input:script}).status).toBe(0);
    expect(script).toContain("StateDirectory=ocula-agent-unified");
    expect(script).toContain(getSshAgentService("unified").config);
    expect(script).not.toContain(getSshAgentService("logs").config);
    expect(script).not.toContain(getSshAgentService("sniff").config);
  });

  it("shows module errors separately from an idle or paused node",()=>{
    const check=(networkState:string,network:boolean,flowWatch?:object)=>{
      const stats={queued:0,sentEvents:0,droppedCount:0,failedBatches:0,uptimeSec:20,
        flowActive:true,flowWatch,
        modules:{applied:{host:false,network,logs:false,discovery:false},networkState,iface:"lo",ports:"auto",captured:0}};
      return collectionHealth({mode:"unified",status:"active",online:true,statsJson:heartbeatStats(stats,null,200000)},200000).state;
    };
    expect(check("error",true)).toBe("需关注");
    expect(check("off",false)).toBe("已暂停");
    expect(check("running",true)).toBe("正常");
    expect(check("running",true,{since:1})).toBe("需关注");
    expect(check("running",true,{since:1,last:190000})).toBe("正常");
    expect(check("running",true,{since:1,last:190000,error:"invalid"})).toBe("需关注");
  });
});
