import { createHash, X509Certificate } from "node:crypto";
import { readFile } from "node:fs/promises";
import { isIP } from "node:net";
import { appPath } from "./app-path";

export const enrollmentTTL = 15 * 60 * 1000;

export function secureEnrollmentRequest(req: Request) {
  const proto = req.headers.get("x-forwarded-proto");
  return proto ? proto === "https" : new URL(req.url).protocol === "https:";
}

export function enrollmentServer(req: Request) {
  const configured = process.env.OCULA_AGENT_SERVER?.trim();
  const host = req.headers.get("x-forwarded-host") || req.headers.get("host");
  const origin = req.headers.get("origin") || (host && req.headers.get("x-forwarded-proto") === "https" ? "https://" + host : new URL(req.url).origin);
  const url = new URL(configured || origin + appPath());
  if (url.href.length > 1024 || url.protocol !== "https:" || url.username || url.password || /[?#]/.test(url.href) ||
      url.pathname.replace(/\/+$/, "") !== appPath().replace(/\/+$/, "")) {
    throw new Error("Invalid HTTPS agent server");
  }
  return url.href.replace(/\/+$/, "");
}

async function certificates(file: string) {
  const text = await readFile(file, "utf8");
  const pattern = /-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g;
  const blocks = text.match(pattern);
  if (!blocks || blocks.length > 4 || text.replace(pattern, "").trim() || text.length > 16000) {
    throw new Error("Invalid public certificate bundle");
  }
  return blocks.map(block => new X509Certificate(block));
}

function matchesServer(cert: X509Certificate, server: string) {
  const host = new URL(server).hostname.replace(/^\[|\]$/g, "");
  return isIP(host) ? cert.checkIP(host) : cert.checkHost(host, { subject: "never" });
}

export async function agentTrust(server: string) {
  const file = process.env.OCULA_AGENT_CA_FILE;
  if (!file) return null;
  if (!process.env.OCULA_AGENT_SERVER) throw new Error("Private trust requires a configured server");
  const bundle = await certificates(file);
  if (bundle.some(c => !c.ca && !matchesServer(c, server))) throw new Error("Certificate address mismatch");
  const sha256 = createHash("sha256");
  for (const c of bundle) sha256.update(c.raw);
  return {
    server, certs: bundle.map(c => c.raw.toString("base64")), sha256: sha256.digest("hex"),
  };
}

export async function enrollmentSettings(req: Request) {
  const server = enrollmentServer(req);
  const trust = await agentTrust(server);
  const dates = trust?.certs.map(c => {
    const x = new X509Certificate(Buffer.from(c, "base64"));
    return { type: x.ca ? "CA" : "HTTPS", expires: new Date(x.validTo).toISOString() };
  }) ?? [];
  if (process.env.OCULA_AGENT_TLS_CERT_FILE) {
    const [leaf] = await certificates(process.env.OCULA_AGENT_TLS_CERT_FILE);
    if (!matchesServer(leaf, server)) throw new Error("Certificate address mismatch");
    dates.push({ type: "HTTPS", expires: new Date(leaf.validTo).toISOString() });
  }
  return { server, trust, dates };
}

// Only enrolled clients advertise trust. A missing mount must never unset an existing pin.
export async function heartbeatTrust(req: Request, digest: string) {
  if (!process.env.OCULA_AGENT_CA_FILE || !/^[a-f0-9]{64}$/.test(digest)) return;
  try {
    const trust = await agentTrust(enrollmentServer(req));
    if (trust && trust.sha256 !== digest) return trust;
  } catch {
    console.warn("[ocula] Agent CA bundle unavailable, retaining existing trust");
  }
}
