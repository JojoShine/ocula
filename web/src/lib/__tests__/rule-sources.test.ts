import { describe, expect, it } from "vitest";
import { parsePack, publicAddress, sourceUrl, examplePack, planChanges } from "../rule-source-pack";

describe("external rule sources", () => {
  it("allows only public HTTPS URLs without credentials, query strings or custom ports", () => {
    expect(sourceUrl("https://EXAMPLE.org/rules.json")).toBe("https://example.org/rules.json");
    for (const url of ["http://example.org", "https://example.org:8443/", "https://user@example.org",
      "https://example.org/?token=test", "https://127.1", "https://[::1]", "https://svc.local"]) {
      expect(() => sourceUrl(url)).toThrow();
    }
    for (const ip of ["127.0.0.1", "169.254.169.254", "10.10.1.1", "172.22.3.2", "192.168.1.1",
      "100.100.100.200", "224.0.0.1", "::ffff:127.0.0.1", "fd00::1"]) expect(publicAddress(ip)).toBe(false);
    expect(publicAddress("1.1.1.1")).toBe(true);
  });

  it("checks format, bounds, duplicate IDs and rejects executable or governance fields", () => {
    const rule = examplePack.rules[0];
    expect(parsePack(JSON.stringify(examplePack)).rules.length).toBeGreaterThan(0);
    for (const rules of [[], [rule, rule], [{ ...rule, mode: "enforce" }], [{ ...rule, script: "no" }],
      [{ ...rule, match: { ...rule.match, minCount: 0 } }], Array(201).fill(rule)]) {
      expect(() => parsePack(JSON.stringify({ ...examplePack, rules }))).toThrow();
    }
    expect(() => parsePack(" ".repeat(262145))).toThrow();
    expect(() => parsePack('{"format":"unknown"}')).toThrow();
  });

  it("diffs by source-local code and preserves unchanged rules", () => {
    const a = examplePack.rules[0];
    const b = { ...a, code: "SECOND" };
    const c = { ...a, code: "THIRD" };
    const d = { ...a, code: "FOURTH" };
    const changes = planChanges([a,b,c], [d,{ ...b, name: "changed" },a]);
    expect(changes.added).toEqual([d]);
    expect(changes.updated.map(r=>r.code)).toEqual([b.code]);
    expect(changes.removed).toEqual([c.code]);
  });
});
