import {expect,it} from "vitest";
import {externalName,guidance,platformLevel} from "../external-guidance";

it("separates source severity, evidence and platform assessment across providers",()=>{
  expect(externalName("OWASP CRS · 941310")?.title).toContain("异常字符编码");
  expect(platformLevel("crs","941310","critical")).toBe("medium");
  expect(guidance("crowdsec","crowdsecurity/http-probing").check).toContain("目标主机");
  expect(guidance("sigma","ffbcb82a-8319-44eb-a1fd-5111a5ac05f2").signal).toContain("502");
  expect(guidance("zap","10024").title).toContain("URL");
  expect(guidance("suricata","941310").check).toContain("SID");
  expect(guidance("crs","9413100").title).not.toContain("XSS");
  expect(platformLevel("sigma","custom","critical")).toBe("critical");
});
