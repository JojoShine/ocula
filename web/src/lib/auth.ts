import crypto from "crypto";
import { appPath } from "./app-path";

export const SESSION_COOKIE_NAME = "ocula_session";
export const AGENT_TOKEN_PREFIX = "ocula_agt_";
const DEFAULT_SESSION_TTL_SECONDS = 60 * 60 * 24 * 7; // 7 days

export interface AdminSessionPayload {
  sub: string;
  iat: number;
  exp: number;
  member?: { memberId:string; revision:number };
}

export interface GeneratedAgentToken {
  token: string;
  tokenHash: string;
  tokenPrefix: string;
}

function sha256Buffer(value: string): Buffer {
  return crypto.createHash("sha256").update(value, "utf8").digest();
}

export function constantTimeEqual(a: string, b: string): boolean {
  return crypto.timingSafeEqual(sha256Buffer(a), sha256Buffer(b));
}

function getSessionSecret(): string {
  return (
    process.env.OCULA_SESSION_SECRET ||
    "ocula-dev-session-secret-change-in-prod-32chars"
  );
}

export function getAdminCredentials(): { username: string; password: string } {
  return {
    username: process.env.OCULA_ADMIN_USERNAME || "admin",
    password: process.env.OCULA_ADMIN_PASSWORD || "ocula-admin-change-me",
  };
}

export function verifyAdminCredentials(
  username: string,
  password: string
): boolean {
  const configured = getAdminCredentials();
  const userOk = constantTimeEqual(username.trim(), configured.username);
  const passOk = constantTimeEqual(password, configured.password);
  return userOk && passOk;
}

function signHmacBase64Url(data: string, secret: string): string {
  return crypto
    .createHmac("sha256", secret)
    .update(data, "utf8")
    .digest("base64url");
}

export function createSessionToken(
  username: string,
  ttlSeconds: number = DEFAULT_SESSION_TTL_SECONDS,
  nowMs: number = Date.now(),
  member?: AdminSessionPayload["member"]
): string {
  const iat = Math.floor(nowMs / 1000);
  const exp = iat + ttlSeconds;
  const payload: AdminSessionPayload = { sub: username, iat, exp, member };
  const encodedPayload = Buffer.from(JSON.stringify(payload), "utf8").toString(
    "base64url"
  );
  const signature = signHmacBase64Url(encodedPayload, getSessionSecret());
  return `${encodedPayload}.${signature}`;
}

export function verifySessionToken(
  token: string | null | undefined,
  nowMs: number = Date.now()
): AdminSessionPayload | null {
  if (!token) return null;
  const parts = token.split(".");
  if (parts.length !== 2) return null;

  const [encodedPayload, providedSig] = parts;
  if (!encodedPayload || !providedSig) return null;

  const expectedSig = signHmacBase64Url(encodedPayload, getSessionSecret());
  if (!constantTimeEqual(providedSig, expectedSig)) {
    return null;
  }

  try {
    const raw = Buffer.from(encodedPayload, "base64url").toString("utf8");
    const parsed = JSON.parse(raw) as Partial<AdminSessionPayload>;
    if (
      typeof parsed.sub !== "string" ||
      typeof parsed.iat !== "number" ||
      typeof parsed.exp !== "number"
    ) {
      return null;
    }
    const nowSec = Math.floor(nowMs / 1000);
    if (parsed.exp <= nowSec) {
      return null;
    }
    if (parsed.member !== undefined && (!parsed.member || typeof parsed.member.memberId !== "string" ||
      !Number.isInteger(parsed.member.revision))) return null;
    return { sub: parsed.sub, iat: parsed.iat, exp: parsed.exp, ...(parsed.member && {member:parsed.member}) };
  } catch {
    return null;
  }
}

function isRequestSecure(req?: Request): boolean {
  const override = process.env.OCULA_COOKIE_SECURE?.trim().toLowerCase();
  if (override === "true" || override === "1") return true;
  if (override === "false" || override === "0") return false;
  if (req) {
    const forwardedProto = req.headers.get("x-forwarded-proto");
    if (forwardedProto) {
      return forwardedProto.split(",")[0].trim().toLowerCase() === "https";
    }
    try {
      return new URL(req.url).protocol === "https:";
    } catch {
      return false;
    }
  }
  return false;
}

export function getSessionCookieOptions(
  maxAgeSeconds: number = DEFAULT_SESSION_TTL_SECONDS,
  req?: Request
) {
  return {
    name: SESSION_COOKIE_NAME,
    httpOnly: true,
    sameSite: "lax" as const,
    secure: isRequestSecure(req),
    path: appPath() || "/",
    maxAge: maxAgeSeconds,
  };
}

export function parseCookieValue(
  cookieHeader: string | null | undefined,
  name: string = SESSION_COOKIE_NAME
): string | null {
  if (!cookieHeader) return null;
  for (const part of cookieHeader.split(";")) {
    const idx = part.indexOf("=");
    if (idx === -1) continue;
    const key = part.slice(0, idx).trim();
    if (key === name) {
      return decodeURIComponent(part.slice(idx + 1).trim());
    }
  }
  return null;
}

export function hashAgentToken(token: string): string {
  return crypto.createHash("sha256").update(token, "utf8").digest("hex");
}

export function generateAgentToken(): GeneratedAgentToken {
  const randomPart = crypto.randomBytes(24).toString("hex");
  const token = `${AGENT_TOKEN_PREFIX}${randomPart}`;
  return {
    token,
    tokenHash: hashAgentToken(token),
    tokenPrefix: token.slice(0, 16),
  };
}

export function verifyAgentToken(token: string, storedHash: string): boolean {
  if (!token.startsWith(AGENT_TOKEN_PREFIX) || !storedHash) {
    return false;
  }
  const actualHash = hashAgentToken(token);
  return constantTimeEqual(actualHash, storedHash);
}

export function extractBearerToken(
  authorizationHeader: string | null | undefined
): string | null {
  if (!authorizationHeader) return null;
  const match = authorizationHeader.trim().match(/^Bearer\s+(\S+)$/i);
  return match ? match[1] : null;
}
