import {expect,it} from "vitest";
import {nodeStatus} from "../agent-management";
import {evaluateHostAdvisories,parseSoftwareAudit} from "../host-advisories";
import {securitySignal} from "../review";

it("compares Windows nodes against their own release and keeps old collection settings",()=>{
  const node={mode:"unified",online:true,status:"active",statsJson:{platform:"windows"}};
  expect(nodeStatus({...node,version:"win-0.2.0"},"0.1.0",1).tags).toContain("可升级");
  expect(nodeStatus({...node,version:"win-0.6.1"},"1.0.0",1).tags).toContain("可升级");
  expect(nodeStatus({...node,version:"win-0.6.2"},"1.0.0",1).version).toBe("已是当前版本");
  expect(securitySignal({kind:"host",fingerprint:"host:node:failedLogons"})).toBe(true);
});
it("separates pending cached Windows updates from installed KBs and CVEs",()=>{
  const audit=parseSoftwareAudit({auditedAt:new Date().toISOString(),windowsKB:["KB1000000"],osUpdateSource:"windows-update-cache",
    osUpdates:[{advisoryId:"KB1234567",pkg:"Windows Update",severity:"high"}]});
  expect(audit?.windowsKB).toEqual(["KB1000000"]);
  const result=evaluateHostAdvisories({osId:"windows"},audit);
  expect(result.advisories).toHaveLength(1);
  expect(result.advisories[0].recommendedVersion).toContain("WSUS");
  expect(result.advisories[0].cveIds).toEqual([]);
});
