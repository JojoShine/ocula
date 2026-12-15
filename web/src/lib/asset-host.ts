import { isIP } from "node:net";

export function parseAssetAuthority(input: string): { host: string; port: number } | null {
  const value = input.trim().toLowerCase();
  const authority = value.startsWith("[")
    ? /^\[([^\]]+)\](?::([0-9]{1,5}))?$/.exec(value)
    : /^([^:[\]]+)(?::([0-9]{1,5}))?$/.exec(value);
  if (!authority && isIP(value) !== 6) return null;
  const port = Number(authority?.[2] ?? 0);
  if (authority?.[2] && (port < 1 || port > 65535)) return null;
  if (value.startsWith("[") && isIP(authority?.[1] ?? "") !== 6) return null;

  let host = (authority?.[1] ?? value).replace(/\.$/, "");
  if (isIP(host) === 6) {
    const address = new URL(`http://[${host}]`).hostname;
    if (address === "[::1]" || address === "[::]") return null;
    const mapped = /^\[::ffff:([0-9a-f]+):([0-9a-f]+)\]$/.exec(address);
    if (!mapped) return { host: address, port };
    const high = parseInt(mapped[1], 16);
    const low = parseInt(mapped[2], 16);
    host = [high >> 8, high & 255, low >> 8, low & 255].join(".");
  }
  if (isIP(host) === 4) {
    return host.startsWith("127.") || host === "0.0.0.0" ? null : { host, port };
  }

  const labels = host.split(".");
  const valid = host.length <= 253 && labels.length > 1 &&
    !/^[0-9]+$/.test(labels[labels.length - 1]) &&
    labels.every((label) => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label));
  return valid && !host.endsWith(".localhost") ? { host, port } : null;
}
