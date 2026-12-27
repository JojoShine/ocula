import { describe, expect, it } from "vitest";
import { evaluateHostAdvisories } from "../host-advisories";
import { parseSoftwareAuditOutput } from "../host-software-audit";
import { BUNDLED_CATALOG, mergeCatalogs, parseCisaKevIds, parseNvdVulnerabilities } from "../cve-catalog";

describe("host firmware, OS and middleware advisories", () => {
  const now = new Date("2026-12-25T00:00:00Z");

  it("flags CentOS 7 EOL and old el7 kernels immediately from host snapshots", () => {
    const res = evaluateHostAdvisories({
      osId: "centos",
      osName: "CentOS Linux 7 (Core)",
      osVersion: "7",
      kernel: "3.10.0-514.el7.x86_64",
    }, null, now);
    expect(res.highest).toBe("high");
    expect(res.total).toBe(2);
    expect(res.advisories.map(a => a.category)).toEqual(["os", "kernel"]);
  });

  it("distinguishes Kylin V10 Halberd (clean) from older Lance (v2207) baseline", () => {
    const halberd = evaluateHostAdvisories({
      osId: "kylin",
      osName: "Kylin Linux Advanced Server V10 (Halberd)",
      osVersion: "V10",
      kernel: "4.19.90-89.11.v2401.ky10.x86_64",
    }, null, now);
    expect(halberd.total).toBe(0);

    const lance = evaluateHostAdvisories({
      osId: "kylin",
      osName: "Kylin Linux Advanced Server V10 (Lance)",
      osVersion: "V10",
      kernel: "4.19.90-52.22.v2207.ky10.x86_64",
    }, null, now);
    expect(lance.total).toBe(1);
    expect(lance.highest).toBe("medium");
    expect(lance.topTitle).toContain("Lance");
  });

  it("avoids false BIOS flash prompts on KVM guests while detecting middleware, containers and distro backports", () => {
    const raw = [
      "virt kvm",
      "dmi bios_vendor SeaBIOS",
      "dmi bios_version rel-1.14.0",
      "dmi bios_date 04/01/2014",
      "dmi product_name Standard PC (Q35 + ICH9, 2009)",
      "microcode 0x2006e05",
      "cpuvuln retbleed: Vulnerable: untrained return thunk",
      "listen nginx",
      "listen node",
      "bin opensshexec OpenSSH_8.8p1, OpenSSL 1.1.1f  31 Mar 2020",
      "pkg openssh-server 8.8p1-25.p25.ky10.x86_64",
      "bin nginx nginx version: nginx/1.20.1",
      "bin node v18.20.4",
      "bin docker Docker version 20.10.24, build 297e128",
      "ctr web-pg\tpostgres:12-alpine\t5432/tcp",
      "ctr minio\tminio/minio:RELEASE.2022-05-08T23-50-31Z\t9000/tcp",
    ].join("\n");

    const audit = parseSoftwareAuditOutput(raw, now.toISOString());
    expect(audit.virtualization).toBe("kvm");
    expect(audit.components.find(c => c.name === "openssh")?.version).toContain("ky10");

    const res = evaluateHostAdvisories({
      osId: "kylin",
      osName: "Kylin Linux Advanced Server V10 (Halberd)",
      osVersion: "V10",
      kernel: "4.19.90-89.11.v2401.ky10.x86_64",
    }, audit, now);

    // Must not falsely warn about BIOS age on KVM guest
    expect(res.advisories.some(a => a.id.startsWith("firmware:bios"))).toBe(false);
    // Must flag CPU vuln with hypervisor guidance
    expect(res.advisories.find(a => a.id === "firmware:cpu-vulns")?.recommendedVersion).toContain("宿主机");
    // Must NOT false-positive on Kylin backported OpenSSH 8.8p1-25.p25.ky10
    expect(res.advisories.some(a => a.component === "OpenSSH")).toBe(false);
    // Must detect Nginx 1.20, Node 18, Docker 20.10, Postgres 12 container, MinIO 2022 container
    const comps = res.advisories.map(a => a.component);
    expect(comps).toEqual(expect.arrayContaining(["Nginx", "Node.js", "Docker Engine", "PostgreSQL", "MinIO"]));
  });

  it("flags outdated BIOS firmware on physical servers", () => {
    const audit = parseSoftwareAuditOutput([
      "virt none",
      "dmi bios_vendor American Megatrends Inc.",
      "dmi bios_version 2.1",
      "dmi bios_date 03/12/2019",
      "dmi product_name NF5280M5",
    ].join("\n"), now.toISOString());

    const res = evaluateHostAdvisories({
      osId: "ubuntu",
      osName: "Ubuntu 22.04.5 LTS",
      osVersion: "22.04",
      kernel: "5.15.0-130-generic",
    }, audit, now);
    expect(res.virtualization).toBe("物理机");
    expect(res.advisories.some(a => a.id.startsWith("firmware:bios"))).toBe(true);
  });

  it("matches concrete CVEs with CVSS scores and parses custom-path procbin OpenResty/nvm Node", () => {
    const raw = [
      "virt kvm",
      "procbin nginx /usr/local/openresty/nginx/sbin/nginx\tnginx version: openresty/1.25.2.1",
      "procbin node /root/.nvm/versions/node/v20.11.0/bin/node\tv20.11.0",
      "procbin postgres /usr/pgsql-16/bin/postgres\tpostgres (PostgreSQL) 16.5",
      "bin opensshexec OpenSSH_9.6p1, OpenSSL 3.0.13",
    ].join("\n");

    const audit = parseSoftwareAuditOutput(raw, now.toISOString());
    expect(audit.components.some(c => c.name === "nginx" && c.version === "1.25.2.1" && c.running)).toBe(true);
    expect(audit.components.some(c => c.name === "node" && c.version === "20.11.0" && c.running)).toBe(true);
    expect(audit.components.some(c => c.name === "postgres" && c.version === "16.5" && c.running)).toBe(true);

    const res = evaluateHostAdvisories({
      osId: "ubuntu",
      osName: "Ubuntu 24.04.1 LTS",
      osVersion: "24.04",
      kernel: "6.8.0-49-generic",
    }, audit, now, BUNDLED_CATALOG);

    const allCves = res.advisories.flatMap(a => a.cveIds ?? []);
    expect(allCves).toEqual(expect.arrayContaining([
      "CVE-2023-44487",
      "CVE-2024-7347",
      "CVE-2025-23419",
      "CVE-2024-22019",
      "CVE-2025-1094",
      "CVE-2024-6387",
    ]));
    expect(res.advisories.find(a => a.cveIds?.includes("CVE-2024-6387"))?.cvss).toBeGreaterThanOrEqual(8.0);
  });

  it("supports custom offline CVE catalog overlay merged with bundled rules", () => {
    const custom = mergeCatalogs(BUNDLED_CATALOG, {
      version: "2026.12.26-offline",
      updatedAt: "2026-12-26T00:00:00Z",
      sources: ["Offline NVD"],
      cves: [{
        cveId: "CVE-2026-99999",
        component: "nginx",
        severity: "critical",
        cvss: 9.8,
        ranges: [{ min: "1.28.0", maxExclusive: "1.28.3" }],
        fixedVersion: "1.28.3+",
        title: "自定义离线测试高危漏洞",
        summary: "离线导入规则验证",
      }],
    });

    const audit = parseSoftwareAuditOutput("bin nginx nginx version: nginx/1.28.1", now.toISOString());
    const res = evaluateHostAdvisories({
      osId: "ubuntu",
      osName: "Ubuntu 24.04.1 LTS",
      osVersion: "24.04",
      kernel: "6.8.0-49-generic",
    }, audit, now, custom);

    const hit = res.advisories.find(a => a.cveIds?.includes("CVE-2026-99999"));
    expect(hit).toBeDefined();
    expect(hit?.severity).toBe("critical");
    expect(hit?.cvss).toBe(9.8);
  });

  it("parses live NVD API v2 CPE ranges and elevates CISA KEV vulnerabilities", () => {
    const kev = parseCisaKevIds({
      catalogVersion: "2026.12.23",
      vulnerabilities: [{ cveID: "CVE-2023-44487" }],
    });
    expect(kev.version).toBe("2026.12.23");
    expect(kev.ids.has("CVE-2023-44487")).toBe(true);

    const nvdSample = {
      vulnerabilities: [
        {
          cve: {
            id: "CVE-2023-44487",
            published: "2023-10-10T14:15:00.000",
            vulnStatus: "Analyzed",
            descriptions: [{ lang: "en", value: "HTTP/2 Rapid Reset attack in Nginx" }],
            metrics: { cvssMetricV31: [{ cvssData: { baseScore: 7.5 } }] },
            configurations: [{
              nodes: [{
                cpeMatch: [
                  { vulnerable: true, criteria: "cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*", versionStartIncluding: "1.9.5", versionEndIncluding: "1.25.2" },
                  { vulnerable: true, criteria: "cpe:2.3:a:f5:nginx_plus:*:*:*:*:*:*:*:*", versionStartIncluding: "r25", versionEndExcluding: "r29" },
                ],
              }],
            }],
          },
        },
        {
          cve: {
            id: "CVE-2025-23419",
            published: "2025-02-05T10:00:00.000",
            vulnStatus: "Analyzed",
            descriptions: [{ lang: "en", value: "TLS session resumption bypass" }],
            metrics: { cvssMetricV31: [{ cvssData: { baseScore: 5.3 } }] },
            configurations: [{
              nodes: [{
                cpeMatch: [
                  { vulnerable: true, criteria: "cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*", versionStartIncluding: "1.11.4", versionEndExcluding: "1.26.3" },
                ],
              }],
            }],
          },
        },
      ],
    };

    const rules = parseNvdVulnerabilities("nginx", "f5", "nginx", nvdSample, kev.ids, 2019);
    expect(rules).toHaveLength(2);
    const rapidReset = rules.find(r => r.cveId === "CVE-2023-44487");
    expect(rapidReset?.kev).toBe(true);
    expect(rapidReset?.ranges).toEqual([{ min: "1.9.5", maxInclusive: "1.25.2" }]);

    const liveCatalog = { version: "2026.12.25-live", updatedAt: now.toISOString(), sources: ["NVD API v2", "CISA KEV"], cves: rules };
    const auditHit = parseSoftwareAuditOutput("bin nginx nginx version: nginx/1.25.2", now.toISOString());
    const resHit = evaluateHostAdvisories({ osId: "ubuntu", osName: "Ubuntu 24.04", osVersion: "24.04", kernel: "6.8.0" }, auditHit, now, liveCatalog);
    expect(resHit.advisories[0]?.cveIds).toEqual(["CVE-2023-44487"]);
    expect(resHit.advisories[0]?.kev).toBe(true);

    const auditFixed = parseSoftwareAuditOutput("bin nginx nginx version: nginx/1.26.3", now.toISOString());
    const resFixed = evaluateHostAdvisories({ osId: "ubuntu", osName: "Ubuntu 24.04", osVersion: "24.04", kernel: "6.8.0" }, auditFixed, now, liveCatalog);
    expect(resFixed.advisories.some(a => (a.cveIds?.length ?? 0) > 0)).toBe(false);
  });

  it("detects Kylin V10 vulnerabilities via native updateinfo, RPM build-time proof, and stale kernel age", () => {
    // 1. Unpatched Kylin V10 Halberd: openssh built in 2024-03-15 (< CVE-2024-6387 disclosure 2024-07-01),
    //    kernel built in 2024-01-12 (> 30 months old), plus native KYLINSA/CVE updateinfo entries.
    const unpatchedRaw = [
      "virt kvm",
      "kbuilt 1705017600", // 2024-01-12
      "bin opensshexec OpenSSH_8.8p1, OpenSSL 1.1.1f",
      "pkg openssh-server 8.8p1-25.p20.ky10.x86_64 1710460800", // 2024-03-15
      "pkg glibc 2.28-93.p08.ky10.x86_64 1704067200", // 2024-01-01
      "secsrc yum-updateinfo",
      "secupd KYLINSA-2025:0142 Important/Sec. kernel-4.19.90-89.15.v2401.ky10.x86_64",
      "secupd CVE-2024-6387 Important/Sec. openssh-server-8.8p1-25.p26.ky10.x86_64",
    ].join("\n");

    const audit1 = parseSoftwareAuditOutput(unpatchedRaw, now.toISOString());
    expect(audit1.kernelBuiltAt).toBe("2024-01-12");
    expect(audit1.osUpdateSource).toBe("yum-updateinfo");
    expect(audit1.osUpdates).toHaveLength(2);
    expect(audit1.components.find(c => c.name === "openssh")?.builtAt).toBe("2024-03-15");

    const res1 = evaluateHostAdvisories({
      osId: "kylin",
      osName: "Kylin Linux Advanced Server V10 (Halberd)",
      osVersion: "V10",
      kernel: "4.19.90-89.11.v2401.ky10.x86_64",
    }, audit1, now, BUNDLED_CATALOG);

    // Must expose native KYLINSA kernel update + openssh CVE-2024-6387 via build-time proof!
    expect(res1.advisories.some(a => a.id === "osupd:kernel" && a.cveIds?.includes("KYLINSA-2025:0142"))).toBe(true);
    expect(res1.advisories.some(a => a.component === "OpenSSH" && a.cveIds?.includes("CVE-2024-6387") && a.reason.includes("2024-03-15"))).toBe(true);

    // 2. Patched Kylin V10 with no updateinfo repo: openssh built AFTER disclosure (2024-08-20 >= 2024-07-01),
    //    but kernel built 2024-01-12 still triggers stale kernel check.
    const patchedRaw = [
      "virt kvm",
      "kbuilt 1705017600", // 2024-01-12
      "bin opensshexec OpenSSH_8.8p1, OpenSSL 1.1.1f",
      "pkg openssh-server 8.8p1-25.p28.ky10.x86_64 1724112000", // 2024-08-20
      "secsrc unavailable",
    ].join("\n");
    const audit2 = parseSoftwareAuditOutput(patchedRaw, now.toISOString());
    const res2 = evaluateHostAdvisories({
      osId: "kylin",
      osName: "Kylin Linux Advanced Server V10 (Halberd)",
      osVersion: "V10",
      kernel: "4.19.90-89.11.v2401.ky10.x86_64",
    }, audit2, now, BUNDLED_CATALOG);

    // Patched openssh (built after 2024-07-01) must NOT falsely trigger CVE-2024-6387
    expect(res2.advisories.some(a => a.component === "OpenSSH" && a.cveIds?.includes("CVE-2024-6387"))).toBe(false);
    // Stale kernel (> 30 months old) MUST trigger kernel:kylin:stale
    expect(res2.advisories.some(a => a.id.startsWith("kernel:kylin:stale:"))).toBe(true);
  });
});

describe("精确版本盘点", () => {
  const host = { osId: "ubuntu", osName: "Ubuntu", osVersion: "22.04", kernel: "5.15.0" };
  const now = new Date("2026-12-25T00:00:00Z");
  it("只排除当前 Ubuntu 包已回补的 CVE，epoch 不参与上游范围比较", () => {
    const audit = parseSoftwareAuditOutput("pkg openssh-server 1:8.9p1-3ubuntu0.18", now.toISOString());
    const component = { ...audit.components[0], patchedCves: ["CVE-2024-6387"] };
    const result = evaluateHostAdvisories(host, { ...audit, components: [component] }, now);
    expect(result.advisories.flatMap(a => a.cveIds ?? [])).toContain("CVE-2023-38408");
    expect(result.advisories.some(a => a.title.includes("6387") || a.title.includes("版本过旧"))).toBe(false);
    expect(evaluateHostAdvisories(host, audit, now).advisories.flatMap(a => a.cveIds ?? [])).toContain("CVE-2024-6387");
  });
  it("大版本仅提示核实，精确版本仍能区分受影响与已修复", () => {
    const check = (v: string) => evaluateHostAdvisories(host, parseSoftwareAuditOutput(
      "ctr db\tpostgres:" + v + "-alpine\t5432/tcp", now.toISOString()), now).advisories.filter(a => a.component === "PostgreSQL");
    expect(check("16").map(a => a.severity)).toEqual(["low"]);
    expect(check("16.6").flatMap(a => a.cveIds ?? [])).toContain("CVE-2025-1094");
    expect(check("16.16")).toEqual([]);
    expect(check("18.7")).toEqual([]);
  });
});

it("keeps RPM evidence scoped to the installed package and preserves unverified matches", () => {
  const host = { osId: "kylin", osName: "Kylin", osVersion: "V10", kernel: "4.19.90" };
  const audit = parseSoftwareAuditOutput([
    "pkg tomcat 9.0.10-31.ky10 1706866333",
    "fix tomcat 9.0.10-31.ky10 CVE-2024-21733",
    "fix tomcat 9.0.10-30.ky10 CVE-2024-12345",
  ].join("\n"));
  const catalog = { ...BUNDLED_CATALOG, cves: ["CVE-2024-21733", "CVE-2024-12345"].map(cveId => ({
    ...BUNDLED_CATALOG.cves[0], component: "tomcat", cveId, distroBackportAware: false,
    ranges: [{ min: "9.0.0", maxExclusive: "9.0.90" }],
  })) };
  const result = evaluateHostAdvisories(host, audit, new Date(), catalog);
  expect(result.advisories.flatMap(a => a.cveIds ?? [])).toEqual(["CVE-2024-12345"]);
});

describe("厂商公告核对", () => {
  const centos = { osId: "centos", osVersion: "7", kernel: "3.10.0-1160.el7.x86_64" };
  const kylin = { osId: "kylin", osVersion: "V10", kernel: "4.19.90.ky10.x86_64" };
  function check(host: typeof centos, component: string, version: string, ...ids: string[]) {
    const audit = parseSoftwareAuditOutput(`pkg ${component} ${version}`);
    const catalog = { ...BUNDLED_CATALOG, cves: ids.map(cveId => ({
      ...BUNDLED_CATALOG.cves[0], component, cveId, distroBackportAware: false,
      ranges: [{ maxExclusive: "99.0.0" }],
    })) };
    return evaluateHostAdvisories(host, audit, new Date(), catalog);
  }

  it("requires matching release, architecture and full RPM build for a backport", () => {
    const version = "7.29.0-59.el7_9.2";
    const id = "CVE-2020-8177";
    const result = check(centos, "curl", version, id, "CVE-2026-999998");
    expect(result.advisories.flatMap(a => a.cveIds ?? [])).toEqual(["CVE-2026-999998"]);
    expect(result.vendorExclusions).toEqual([{ component: "curl", version, cveId: id, basis: "CESA-2020:5002" }]);
    for (const host of [kylin, { ...centos, osVersion: "8" }, { ...centos, kernel: "4.19.aarch64" }]) {
      expect(check(host, "curl", version, id).advisories.some(a => a.cveIds?.includes(id))).toBe(true);
    }
    expect(check(centos, "curl", version + ".local", id).vendorExclusions).toBeUndefined();
    expect(check(kylin, "glibc", "2.28-98.p02.ky10", "CVE-2023-4806").vendorExclusions).toHaveLength(1);
  });

  it("respects both ends of upstream ranges without crossing Tomcat branches", () => {
    const id = "CVE-2024-38286";
    for (const v of ["9.0.13", "9.0.89", "8.5.10", "9.0.10-custom"]) {
      expect(check(kylin, "tomcat", v, id).advisories.some(a => a.cveIds?.includes(id))).toBe(true);
    }
    for (const v of ["9.0.10-31.ky10", "9.0.90"]) {
      expect(check(kylin, "tomcat", v, id).vendorExclusions?.[0]?.cveId).toBe(id);
    }
    expect(check(kylin, "curl", "7.71.0", "CVE-2020-8177").vendorExclusions).toHaveLength(1);
    expect(check(kylin, "curl", "7.70.0", "CVE-2020-8177").vendorExclusions).toBeUndefined();
  });
});

it("keeps later build dates separate from verified fixes", () => {
  const host = { osId: "kylin", osVersion: "V10", kernel: "4.19.90.ky10.x86_64" };
  const audit = parseSoftwareAuditOutput("pkg openssh-server 8.8p1-25.test.ky10 1724112000");
  const pending = evaluateHostAdvisories(host, audit);
  expect(pending.pendingBackports?.[0]?.cveIds).toContain("CVE-2024-6387");
  audit.components[0].patchedCves = ["CVE-2024-6387"];
  const fixed = evaluateHostAdvisories(host, audit);
  expect(fixed.pendingBackports?.flatMap(p => p.cveIds) ?? []).not.toContain("CVE-2024-6387");
});
