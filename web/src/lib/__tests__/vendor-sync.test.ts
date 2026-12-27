import { expect, it, vi } from "vitest";
import { createHash } from "node:crypto";
import { gzipSync } from "node:zlib";
import { advisoryCatalogSchema, BUNDLED_CATALOG, mergeCatalogs, type VendorFeeds } from "../cve-catalog";
import { evaluateHostAdvisories } from "../host-advisories";
import { parseSoftwareAuditOutput } from "../host-software-audit";
import { parseCurl, parseTomcat, refreshVendors, readKylin } from "../vendor-sync";

const id = "CVE-2026-999997";
const section = (range: string) => `<p><strong>Example</strong><a>${id}</a></p><p>Affects: ${range}</p>`;
const checkedAt = "2026-12-27T01:00:00.000Z";

it("keeps only unambiguous upstream ranges and handles disjoint intervals", () => {
  expect(parseTomcat(section("9.0.10 to 9.0.19"))[id]).toEqual([["9.0.10", "9.0.20"]]);
  expect(parseTomcat(section("9.0.10") + section("unknown"))[id]).toBeUndefined();
  const row = (events: unknown[]) => ({ aliases: [id], affected: [{ ranges: [{ type: "SEMVER", events }] }] });
  expect(parseCurl([row([{ introduced: "7.0.0" }])])[id]).toBeUndefined();
  expect(parseCurl([row([{ introduced: "7.0.0" }, { fixed: "7.1.0" }, { introduced: "8.2.0" }, { fixed: "8.3.0" }])])[id]).toHaveLength(2);
});

it("preserves the last good feed when the official source cannot be verified", async () => {
  const old: VendorFeeds = { tomcat: { checkedAt, ranges: { [id]: [["9.0.10", "9.0.20"]] } } };
  const fetcher = vi.fn(async () => new Response("<html>proxy</html>"));
  const result = await refreshVendors(old, fetcher);
  expect(result.feeds).toEqual(old);
  expect(result.warnings).toHaveLength(3);
  expect(result.updated).toBe(0);
});

it("verifies the Kylin repository checksum and uses only explicit fixes", async () => {
  const gz = gzipSync(`<otherdata>
<package pkgid="x" name="curl" arch="x86_64">
  <version epoch="0" ver="7.71.1" rel="57.ky10"/>
  <changelog>- DESC:Fix ${id}</changelog>
  <changelog>- Revert fix CVE-2020-1234</changelog>
</package>
</otherdata>`);
  const sum = createHash("sha256").update(gz).digest("hex");
  expect(await readKylin(gz, sum)).toEqual({ "curl@7.71.1-57.ky10": [id] });
  await expect(readKylin(gz, "0".repeat(64))).rejects.toThrow();
});

it("uses fresh ranges after an offline round trip and rejects malformed exclusions", () => {
  const feed = { checkedAt, ranges: { [id]: [["9.0.11", "9.0.20"]] } };
  const data = { ...BUNDLED_CATALOG, vendor: { tomcat: feed }, cves: [{
    ...BUNDLED_CATALOG.cves[0], component: "tomcat", cveId: id, distroBackportAware: false, ranges: [{maxExclusive:"10.0.0"}],
  }] };
  const catalog = mergeCatalogs(BUNDLED_CATALOG, advisoryCatalogSchema.parse(JSON.parse(JSON.stringify(data))));
  const check = (ver: string) => evaluateHostAdvisories({ osId: "kylin", osVersion: "V10" },
    parseSoftwareAuditOutput("pkg tomcat " + ver), new Date(), catalog);
  expect(check("9.0.10-31.ky10").vendorExclusions?.some(x => x.cveId === id)).toBe(true);
  expect(check("9.0.11-31.ky10").advisories.some(x => x.cveIds?.includes(id))).toBe(true);
  feed.ranges[id] = [["9.0.30", "9.0.20"]];
  expect(advisoryCatalogSchema.safeParse(data).success).toBe(false);
});
