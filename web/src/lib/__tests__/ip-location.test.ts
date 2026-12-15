import { describe, expect, it } from "vitest";
import { ipLocation } from "../ip-location";

describe("source IP location", () => {
  it("uses the bundled database for IPv4, mapped IPv4 and IPv6", async () => {
    const expected = "中国 · 广东省 · 深圳市";
    expect(await ipLocation("120.24.78.68")).toBe(expected);
    expect(await ipLocation("::ffff:120.24.78.68")).toBe(expected);
    expect(await ipLocation("2001:4860:4860::8888")).toMatch(/^美国/);
    expect(await ipLocation("240e::1")).toBe("中国 · 北京市");
  });

  it("distinguishes local sources from unknown locations", async () => {
    for (const ip of ["10.0.0.2", "172.31.1.2", "::ffff:192.168.0.1", "127.0.0.1", "::1", "fd12::1", "fe80::1"]) {
      expect(await ipLocation(ip)).toBe("内网地址");
    }
    for (const ip of [null, "invalid", "192.0.2.1", "2001:db8::1"]) {
      expect(await ipLocation(ip)).toBe("归属地未知");
    }
  });
});
