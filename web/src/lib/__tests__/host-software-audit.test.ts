import { expect, it } from "vitest";
import {
  parseSoftwareAuditOutput,
  READ_SOFTWARE_AUDIT,
  SOFTWARE_AUDIT_TIMEOUT_MS,
} from "../host-software-audit";

it("bounds all slow probes and skips repeated online yum/dnf checks on offline hosts", () => {
  expect(SOFTWARE_AUDIT_TIMEOUT_MS).toBeGreaterThanOrEqual(40_000);
  expect(READ_SOFTWARE_AUDIT).toContain('TFLAG="-k 2"');
  expect(READ_SOFTWARE_AUDIT).toContain("t 5 rpm -q");
  expect(READ_SOFTWARE_AUDIT).toContain("t 3 docker ps");
  expect(READ_SOFTWARE_AUDIT).toContain("t 2 ss -tlnp");
  expect(READ_SOFTWARE_AUDIT).toContain('if [ "$rc" -eq 0 ]');
  expect(READ_SOFTWARE_AUDIT).not.toContain("timeout 10 dnf");
  expect(READ_SOFTWARE_AUDIT).not.toContain("timeout 10 yum");
});

it("parses firmware, kernel build date, Kylin advisories, middleware, and containers", () => {
  const sample = [
    "virt kvm",
    "dmi bios_vendor SeaBIOS",
    "dmi bios_date 04/01/2014",
    "kbuilt 1704067200",
    "procbin nginx /usr/local/nginx/sbin/nginx\tnginx version: nginx/1.24.0",
    "pkg openssh-server 8.2p1-9.p15.ky10 1690000000",
    "secsrc dnf-updateinfo",
    "secupd KYLINSA-2024:0123 Important/Sec. openssh-server-8.2p1-9.p22.ky10.x86_64",
    "ctr redis-cache\tredis:7.2.4-alpine\t6379/tcp",
  ].join("\n");
  const audit = parseSoftwareAuditOutput(sample);
  expect(audit.virtualization).toBe("kvm");
  expect(audit.biosVendor).toBe("SeaBIOS");
  expect(audit.kernelBuiltAt).toBe("2024-01-01");
  expect(audit.osUpdateSource).toBe("dnf-updateinfo");
  expect(audit.osUpdates).toHaveLength(1);
  expect(audit.osUpdates[0]).toMatchObject({
    advisoryId: "KYLINSA-2024:0123",
    severity: "high",
    pkg: "openssh-server",
  });
  expect(audit.components.some((c) => c.name === "nginx" && c.version === "1.24.0")).toBe(true);
  expect(audit.components.some((c) => c.name === "redis" && c.version === "7.2.4")).toBe(true);
});
