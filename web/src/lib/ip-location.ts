import { BlockList, isIP } from "node:net";
import { IP2Region } from "ip2region/node";

const local = new BlockList();
local.addSubnet("10.0.0.0", 8);
local.addSubnet("172.16.0.0", 12);
local.addSubnet("192.168.0.0", 16);
local.addSubnet("127.0.0.0", 8);
local.addSubnet("169.254.0.0", 16);
local.addAddress("::1", "ipv6");
local.addSubnet("fc00::", 7, "ipv6");
local.addSubnet("fe80::", 10, "ipv6");

const countries = new Intl.DisplayNames(["zh-CN"], { type: "region", fallback: "none" });
const unknown = "归属地未知";
let database: ReturnType<typeof IP2Region.open> | undefined;

export async function ipLocation(ip: string | null): Promise<string> {
  return (await ipProfile(ip)).location;
}

export async function ipProfile(ip:string|null): Promise<{location:string;isp?:string;asn?:number}> {
  if (!ip || !isIP(ip)) return {location:unknown};
  if (local.check(ip, ip.includes(":") ? "ipv6" : "ipv4")) return {location:"内网地址"};
  try {
    database ??= IP2Region.open({ mappedIPv6: "ipv4" });
    const result = (await database).lookup(ip);
    if (!result) return {location:unknown};
    const code = result.country?.code;
    const country = (code && countries.of(code)) || result.country?.name;
    const parts = [country, ...(result.subdivisions ?? []).map(s => s.name), result.city?.name];
    return {location:[...new Set(parts.filter(Boolean))].join(" · ") || unknown,isp:result.isp || result.organization,asn:result.asn};
  } catch {
    return {location:unknown};
  }
}
