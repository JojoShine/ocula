import {expect,it} from "vitest";
import {missingPacketState} from "../packet-state";

it("distinguishes summary, missing payload, receipt timeout, removal and expiry",()=>{
  expect(missingPacketState({fieldRefs:[]})).toBe("missing");
  expect(missingPacketState({},null,true)).toBe("summary");
  expect(missingPacketState({businessPendingUntil:Date.now()+60000})).toBe("pending");
  expect(missingPacketState({businessPendingUntil:1})).toBe("failed");
  expect(missingPacketState({businessSnapshot:true})).toBe("removed");
  expect(missingPacketState({businessSnapshot:true},new Date(0))).toBe("expired");
  expect(missingPacketState({businessSnapshot:true,snapshotExpiresAt:1})).toBe("expired");
});
