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

it("uses the Ubuntu Nginx package revision only for the matching system binary", () => {
  const audit = parseSoftwareAuditOutput([
    "procbin nginx /usr/sbin/nginx\tnginx version: nginx/1.18.0",
    "procbin nginx /usr/local/nginx/sbin/nginx\tnginx version: nginx/1.23.0",
    "pkg nginx 1.18.0-6ubuntu14.25",
    "ctr cache\tredis:7-alpine\t6379/tcp",
  ].join("\n"));
  expect(audit.components).toMatchObject([
    { source: "package", version: "1.18.0-6ubuntu14.25" },
    { source: "host", version: "1.23.0" },
    { source: "container", version: "7" },
  ]);
});

it("matches RPM fix evidence by package and revision and verifies database versions by container", () => {
  const audit = parseSoftwareAuditOutput([
    "pkg tomcat 9.0.10-31.ky10 1706866333",
    "fix tomcat 9.0.10-30.ky10 CVE-2023-1111",
    "fix tomcat 9.0.10-31.ky10 CVE-2024-21733,CVE-2023-24998",
    "ctr db\tpostgres:15-alpine\t5432/tcp",
    "ctr db2\tpostgres:15-alpine\t5432/tcp",
    "dbver db postgres:15-alpine postgres 15.12",
    "dbver db2 postgres:14-alpine postgres 14.3",
  ].join("\n"));
  expect(audit.components.find(c => c.name === "tomcat")?.patchedCves).toEqual(["CVE-2024-21733", "CVE-2023-24998"]);
  expect(audit.components.filter(c => c.source === "container").map(c => c.version)).toEqual(["15.12", "15"]);
});

it("keeps system RPM revisions even if a container or a custom install has the same component", () => {
  const audit = parseSoftwareAuditOutput([
    "ctr db\tredis:7-alpine\t6379/tcp",
    "procbin nginx /usr/local/nginx/sbin/nginx\tnginx version: nginx/1.27.0",
    "pkg nginx 1.20.1-3.ky10", "pkg redis 6.2.6-4.ky10",
  ].join("\n"));
  expect(audit.components.filter(c => c.source === "package").map(c => c.version)).toEqual(["1.20.1-3.ky10", "6.2.6-4.ky10"]);
});
