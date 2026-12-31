import reviewedSites from "./reviewed-sites.json";
import crypto from "crypto";
import type {
  AuthType,
  FindingDirection,
  IngestEvent,
  IngestFinding,
  SensitivityLevel,
} from "./protocol";
import { detectWebSecuritySignals } from "./websec";
import { observeTraversalResponse } from "./attack-outcome";

export function isReviewedPasswordPolicyResponse(host: string, method: string, path: string, status: number, body?: string): boolean {
  if (!reviewedSites.host || host !== reviewedSites.host || (method !== "GET" && method !== "PUT") ||
      path !== "/api/system/system-config" || status !== 200 || !body) return false;
  try {
    const policy = JSON.parse(body)?.data?.password_policy;
    return policy === "basic" || policy === "standard" || policy === "strict";
  } catch {
    return false;
  }
}

export function isPasswordPolicyFinding(finding: IngestFinding): boolean {
  return finding.direction === "response_body" && finding.jsonPath === "$.data.password_policy" && finding.dataType === "password";
}

export type SensitiveDataType =
  | "china_id_card"
  | "bank_card"
  | "cn_phone"
  | "email"
  | "aliyun_ak"
  | "aws_ak"
  | "private_key"
  | "jwt"
  | "password"
  | "secret_key";

export const SENSITIVE_LEVEL_MAP: Record<SensitiveDataType, SensitivityLevel> =
  {
    china_id_card: "L4",
    bank_card: "L4",
    aliyun_ak: "L4",
    aws_ak: "L4",
    private_key: "L4",
    jwt: "L4",
    password: "L4",
    secret_key: "L4",
    cn_phone: "L3",
    email: "L2",
  };

const UUID_TOKEN = /\b[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}\b/gi;
const UUID_REGEX = new RegExp(`^${UUID_TOKEN.source}$`, "i");

export function isTraceIdentifier(header: string, value: string): boolean {
  const id = value.trim();
  if (header === "traceparent") return /^00-[0-9a-f]{32}-[0-9a-f]{16}-[0-9a-f]{2}$/i.test(id);
  return /^(?:x-)?(?:request|trace|correlation)-id$/.test(header) &&
    (UUID_REGEX.test(id) || /^(?:[0-9a-f]{16}|[0-9a-f]{32})$/i.test(id));
}

const DIGITS_REGEX = /^\d+$/;
const LONG_HEX_REGEX = /^[0-9a-f]{16,}$/i;
const OPAQUE_ID_REGEX = /^[A-Za-z0-9_-]{24,}$/;

const ID_CARD_WEIGHTS = [7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2];
const ID_CARD_CHECK_CODES = [
  "1",
  "0",
  "X",
  "9",
  "8",
  "7",
  "6",
  "5",
  "4",
  "3",
  "2",
];

// Mask even incomplete blocks. Alert only on a payload prefix, not quoted PEM labels in code.
const PEM_BEGIN = /-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----/;
const PEM_PRIVATE_KEY_GLOBAL = new RegExp(
  PEM_BEGIN.source + /[\s\S]*?(?:-----END (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----|$)/.source, "g"
);
const PEM_KEY_MATERIAL_GLOBAL = new RegExp(
  PEM_BEGIN.source + /(?:\s|\\[rn])*(?:Proc-Type: *4,ENCRYPTED\s+DEK-Info: *[\w,-]+\s+)?[A-Za-z0-9+/]{16}/.source, "g"
);
const JWT_GLOBAL =
  /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g;
const ALIYUN_AK_GLOBAL = /\bLTAI[A-Za-z0-9]{12,26}\b/g;
const AWS_AK_GLOBAL = /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g;
const CHINA_ID_GLOBAL =
  /(?<![0-9A-Za-z])[1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx](?![0-9A-Za-z])/g;
const BANK_CARD_GLOBAL = /(?<!\d)[3-6]\d{14,18}(?!\d)/g;
const COORDINATE_KEY = /^(?:(?:sta|station|bus)[_-]?)?(lat(?:itude)?|lng|lon(?:gitude)?)$/i;
const CN_PHONE_GLOBAL = /(?<!\d)1[3-9]\d{9}(?!\d)/g;
const EMAIL_GLOBAL =
  /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g;
const MANAGEMENT_SIGNATURE_REGEX = /^[0-9a-f]{64}$/i;
const MANAGEMENT_NONCE_REGEX = /^[0-9a-f]{32}$/i;

const PASSWORD_KEY_REGEX =
  /(?:^|[_.-])(pass(?:word|wd)?|pwd|login_?pass|user_?pass)(?:$|[_.-])/i;
const SECRET_KEY_REGEX =
  /(?:^|[_.-])(secret(?:_?key)?|access_?key_?secret|private_?key|api_?secret|client_?secret|app_?secret|signing_?key|master_?key|token_?secret|ak_?secret|sk)(?:$|[_.-])/i;

const ALREADY_MASKED_REGEX = /(\*{3,}|\[REDACTED[^\]]*\])/;

function sha256Short(value: string, length: number = 16): string {
  return crypto
    .createHash("sha256")
    .update(value, "utf8")
    .digest("hex")
    .slice(0, length);
}

function classifyPathSegment(
  segment: string
): "{uuid}" | "{id}" | null {
  if (UUID_REGEX.test(segment)) {
    return "{uuid}";
  }
  if (DIGITS_REGEX.test(segment)) {
    return "{id}";
  }
  if (
    LONG_HEX_REGEX.test(segment) &&
    (/\d/.test(segment) || segment.length >= 24)
  ) {
    return "{id}";
  }
  if (
    OPAQUE_ID_REGEX.test(segment) &&
    /\d/.test(segment) &&
    /[A-Za-z]/.test(segment)
  ) {
    return "{id}";
  }
  return null;
}

/**
 * Normalizes a URL path by stripping query/fragment and collapsing dynamic IDs
 * (numeric IDs, Snowflake IDs, UUIDs, long hex hashes, opaque IDs) into `{id}` or `{uuid}`.
 */
export function normalizePath(rawPath: string): string {
  let pathOnly = rawPath.trim();
  if (!pathOnly) return "/";

  // If a full URL was passed, extract pathname
  if (/^https?:\/\//i.test(pathOnly)) {
    try {
      pathOnly = new URL(pathOnly).pathname;
    } catch {
      // fall through
    }
  }

  const hashIdx = pathOnly.indexOf("#");
  if (hashIdx !== -1) pathOnly = pathOnly.slice(0, hashIdx);
  const queryIdx = pathOnly.indexOf("?");
  if (queryIdx !== -1) pathOnly = pathOnly.slice(0, queryIdx);

  if (!pathOnly.startsWith("/")) {
    pathOnly = `/${pathOnly}`;
  }

  const segments = pathOnly.split("/").filter((seg) => seg.length > 0);
  if (segments.length === 0) return "/";

  const normalized = segments.map((seg) => classifyPathSegment(seg) ?? seg);
  return `/${normalized.join("/")}`;
}

/**
 * Extracts dynamic path parameter values and returns an irreversible hash token
 * so IDOR traversal detection can count distinct IDs without storing raw IDs.
 */
export function extractPathIdTokenSample(rawPath: string): string | null {
  let pathOnly = rawPath.trim();
  if (/^https?:\/\//i.test(pathOnly)) {
    try {
      pathOnly = new URL(pathOnly).pathname;
    } catch {
      // fall through
    }
  }
  const queryIdx = pathOnly.indexOf("?");
  if (queryIdx !== -1) pathOnly = pathOnly.slice(0, queryIdx);

  const segments = pathOnly.split("/").filter((seg) => seg.length > 0);
  const idParts: string[] = [];
  for (let i = 0; i < segments.length; i += 1) {
    const kind = classifyPathSegment(segments[i]);
    if (kind !== null) {
      idParts.push(`${i}:${segments[i]}`);
    }
  }
  if (idParts.length === 0) return null;
  return `id_${sha256Short(idParts.join("|"), 16)}`;
}

/**
 * Validates an 18-digit Mainland China Resident Identity Card number,
 * including birth date validity and GB 11643-1999 ISO 7064 MOD 11-2 checksum.
 */
export function isValidChinaIdCard(value: string): boolean {
  const cleaned = value.trim().toUpperCase();
  if (!/^[1-9]\d{5}(19|20)\d{2}(0[1-9]|1[0-2])(0[1-9]|[12]\d|3[01])\d{3}[\dX]$/.test(cleaned)) {
    return false;
  }

  const year = Number(cleaned.slice(6, 10));
  const month = Number(cleaned.slice(10, 12));
  const day = Number(cleaned.slice(12, 14));
  const date = new Date(Date.UTC(year, month - 1, day));
  if (
    date.getUTCFullYear() !== year ||
    date.getUTCMonth() + 1 !== month ||
    date.getUTCDate() !== day
  ) {
    return false;
  }

  let sum = 0;
  for (let i = 0; i < 17; i += 1) {
    sum += Number(cleaned[i]) * ID_CARD_WEIGHTS[i];
  }
  const expected = ID_CARD_CHECK_CODES[sum % 11];
  return cleaned[17] === expected;
}

/**
 * Validates a payment/bank card number using Luhn mod-10 checksum.
 */
export function isValidBankCardLuhn(value: string): boolean {
  const digits = value.replace(/[\s-]/g, "");
  if (!/^[3-6]\d{12,18}$/.test(digits)) {
    return false;
  }
  // Reject all-identical digits (e.g. 4444444444444444)
  if (/^(\d)\1+$/.test(digits)) {
    return false;
  }

  let sum = 0;
  let shouldDouble = false;
  for (let i = digits.length - 1; i >= 0; i -= 1) {
    let digit = digits.charCodeAt(i) - 48;
    if (shouldDouble) {
      digit *= 2;
      if (digit > 9) digit -= 9;
    }
    sum += digit;
    shouldDouble = !shouldDouble;
  }
  return sum % 10 === 0;
}

/**
 * Mandatory irreversible masking for all sensitive data types.
 * Never returns plaintext sensitive values.
 */
export function maskValue(dataType: string, raw: string): string {
  const value = raw.trim();
  if (!value) return "[REDACTED]";

  switch (dataType) {
    case "china_id_card": {
      if (value.length >= 6) {
        return `${value.slice(0, 3)}*************${value.slice(-2)}`;
      }
      return "[REDACTED_ID]";
    }
    case "bank_card": {
      const digits = value.replace(/[\s-]/g, "");
      if (digits.length >= 12) {
        return `${digits.slice(0, 4)}********${digits.slice(-4)}`;
      }
      return "[REDACTED_CARD]";
    }
    case "cn_phone": {
      const digits = value.replace(/\D/g, "");
      if (digits.length === 11) {
        return `${digits.slice(0, 3)}****${digits.slice(-4)}`;
      }
      return "[REDACTED_PHONE]";
    }
    case "email": {
      const atIdx = value.indexOf("@");
      if (atIdx > 0) {
        const local = value.slice(0, atIdx);
        const domain = value.slice(atIdx + 1);
        const prefix = local.slice(0, Math.min(2, local.length));
        return `${prefix}***@${domain}`;
      }
      return "[REDACTED_EMAIL]";
    }
    case "aliyun_ak":
    case "aws_ak": {
      if (value.length >= 8) {
        return `${value.slice(0, 4)}************${value.slice(-2)}`;
      }
      return "[REDACTED_AK]";
    }
    case "private_key":
      return "-----BEGIN PRIVATE KEY-----[REDACTED]-----END PRIVATE KEY-----";
    case "jwt":
      return "eyJ***[REDACTED_JWT]***";
    case "password":
      return "[REDACTED_PASSWORD]";
    case "secret_key":
      return "[REDACTED_SECRET]";
    default:
      return "[REDACTED]";
  }
}

export function isMirroredCacheBuster(host: string, values: string[], origins: string[]): boolean {
  if (values.length !== 1 || !/^[0-9]{19}$/.test(values[0]) || origins.length !== 1) return false;
  const raw = origins[0].trim();
  try {
    const origin = new URL(raw);
    return (origin.protocol === "http:" || origin.protocol === "https:") &&
      origin.host.toLowerCase() === host.toLowerCase() && !origin.username && !origin.password &&
      origin.pathname === "/" && !raw.includes("#") && origin.search === `?_cb=${values[0]}`;
  } catch {
    return false;
  }
}

// Compare whole degrees without rounding a non-zero fraction at the poles or date line.
function coordinateCardFraction(raw: string, key?: string): string | undefined {
  const axis = key && COORDINATE_KEY.exec(key)?.[1];
  if (!axis) return;
  const parts = /^[+-]?(\d{1,3})\.([3-6]\d{14,18})$/.exec(raw.trim());
  if (parts && Number(parts[1]) < (/^lat/i.test(axis) ? 90 : 180)) return parts[2];
}

// Older probes aggregate array entries by path. Keep the finding unless
// coordinates explain every hit and no other card is present at that path.
export function filterLegacyCoordinateHits(findings: IngestFinding[], raw: IngestEvent["ephemeralRaw"]) {
  if (!raw?.responseBody || raw.truncated) return findings;
  const candidate = (f: IngestFinding) => f.direction === "response_body" && f.dataType === "bank_card" &&
    f.jsonPath.startsWith("$.") && COORDINATE_KEY.test(f.jsonPath.slice(f.jsonPath.lastIndexOf(".") + 1));
  if (!findings.some(candidate)) return findings;
  let body: unknown;
  try {
    body = JSON.parse(raw.responseBody);
  } catch {
    return findings;
  }
  return findings.filter(f => {
    if (!candidate(f)) return true;
    const parts = f.jsonPath.replaceAll("[*]", ".[*]").split(".").slice(1);
    let values: unknown[] = [body];
    for (const part of parts) {
      values = values.flatMap(value => {
        if (part === "[*]") return Array.isArray(value) ? value : [];
        if (!value || typeof value !== "object" || !Object.hasOwn(value, part)) return [];
        return [(value as Record<string, unknown>)[part]];
      });
    }
    let hits = 0;
    for (const value of values) {
      if (typeof value === "number" && Math.abs(value) >= 1e14) return true;
      if (typeof value !== "string" || !value.match(BANK_CARD_GLOBAL)) continue;
      const fraction = coordinateCardFraction(value, parts.at(-1));
      if (!fraction) return true;
      if (isValidBankCardLuhn(fraction) && !isValidChinaIdCard(fraction)) hits++;
    }
    return hits !== f.matchedCount;
  });
}

export interface DetectedMatch {
  dataType: SensitiveDataType;
  level: SensitivityLevel;
  maskedSample: string;
}

/**
 * Detects sensitive patterns inside a single string value (optionally with its field key).
 */
export function detectSensitiveInString(
  raw: string,
  fieldKey?: string,
  distinctPhones?: Set<string>,
): DetectedMatch[] {
  if (!raw) return [];
  const matches: DetectedMatch[] = [];
  for (const m of raw.matchAll(PEM_KEY_MATERIAL_GLOBAL)) {
    matches.push({
      dataType: "private_key",
      level: SENSITIVE_LEVEL_MAP.private_key,
      maskedSample: maskValue("private_key", m[0]),
    });
  }
  if (ALREADY_MASKED_REGEX.test(raw)) return matches;

  if (fieldKey) {
    if (!/^is[_-]?pass$/i.test(fieldKey) && PASSWORD_KEY_REGEX.test(fieldKey) && raw.trim().length > 0) {
      matches.push({
        dataType: "password",
        level: SENSITIVE_LEVEL_MAP.password,
        maskedSample: maskValue("password", raw),
      });
    } else if (SECRET_KEY_REGEX.test(fieldKey) && raw.trim().length >= 4) {
      matches.push({
        dataType: "secret_key",
        level: SENSITIVE_LEVEL_MAP.secret_key,
        maskedSample: maskValue("secret_key", raw),
      });
    }
  }

  for (const m of raw.matchAll(JWT_GLOBAL)) {
    matches.push({
      dataType: "jwt",
      level: SENSITIVE_LEVEL_MAP.jwt,
      maskedSample: maskValue("jwt", m[0]),
    });
  }

  for (const m of raw.matchAll(ALIYUN_AK_GLOBAL)) {
    matches.push({
      dataType: "aliyun_ak",
      level: SENSITIVE_LEVEL_MAP.aliyun_ak,
      maskedSample: maskValue("aliyun_ak", m[0]),
    });
  }

  for (const m of raw.matchAll(AWS_AK_GLOBAL)) {
    matches.push({
      dataType: "aws_ak",
      level: SENSITIVE_LEVEL_MAP.aws_ak,
      maskedSample: maskValue("aws_ak", m[0]),
    });
  }

  const validIdCards = new Set<string>();
  for (const m of raw.matchAll(CHINA_ID_GLOBAL)) {
    if (isValidChinaIdCard(m[0])) {
      validIdCards.add(m[0]);
      matches.push({
        dataType: "china_id_card",
        level: SENSITIVE_LEVEL_MAP.china_id_card,
        maskedSample: maskValue("china_id_card", m[0]),
      });
    }
  }

  for (const m of raw.matchAll(BANK_CARD_GLOBAL)) {
    if (!validIdCards.has(m[0]) && isValidBankCardLuhn(m[0]) && !coordinateCardFraction(raw, fieldKey)) {
      matches.push({
        dataType: "bank_card",
        level: SENSITIVE_LEVEL_MAP.bank_card,
        maskedSample: maskValue("bank_card", m[0]),
      });
    }
  }

  const phoneText = raw.length >= 36 && raw.includes("-") ? raw.replace(UUID_TOKEN, " ") : raw;
  for (const m of phoneText.matchAll(CN_PHONE_GLOBAL)) {
    distinctPhones?.add(m[0]);
    matches.push({
      dataType: "cn_phone",
      level: SENSITIVE_LEVEL_MAP.cn_phone,
      maskedSample: maskValue("cn_phone", m[0]),
    });
  }

  for (const m of raw.matchAll(EMAIL_GLOBAL)) {
    matches.push({
      dataType: "email",
      level: SENSITIVE_LEVEL_MAP.email,
      maskedSample: maskValue("email", m[0]),
    });
  }

  return matches;
}

// Older Agents may send opaque tokens that do not match the JWT signature.
// Drop malformed session snippets if the value boundary cannot be established.
const sessionLabel=/(?:token|session[-_]?id|authorization|cookie)["']?\s*:/i;
const sessionQuery=/(\b[a-z0-9_.-]*(?:token|session[-_]?id|authorization|cookie)=)[^&\s]+/gi;
export function maskSessionFields(input:string):string {
  const text=input.replace(sessionQuery,"$1[REDACTED_SECRET]");
  if(!sessionLabel.test(text) && !text.includes("\\u"))return text;
  if(/^\s*[\[{]/.test(text)){
    try{
      const parsed=JSON.parse(text);
      return JSON.stringify(parsed,(key,value)=>{
        if(/(?:token|session[-_]?id|authorization|cookie)$/i.test(key))return "[REDACTED_SECRET]";
        if(typeof value==="string" && sessionLabel.test(value))return "[REDACTED_SECRET]";
        return value;
      });
    }catch{return "[REDACTED_SECRET]";}
  }
  return sessionLabel.test(text)?"[REDACTED_SECRET]":text;
}

/**
 * Defense-in-depth sanitizer: replaces every plaintext sensitive secret or PII in arbitrary text
 * with its irreversible masked form.
 */
export function sanitizeText(input: string): string {
  if (!input) return input;
  let out = maskSessionFields(input);

  // 1. PEM private keys
  out = out.replace(PEM_PRIVATE_KEY_GLOBAL, (m) => maskValue("private_key", m));
  // 2. JWTs
  out = out.replace(JWT_GLOBAL, (m) => maskValue("jwt", m));
  // 3. Cloud AKs
  out = out.replace(ALIYUN_AK_GLOBAL, (m) => maskValue("aliyun_ak", m));
  out = out.replace(AWS_AK_GLOBAL, (m) => maskValue("aws_ak", m));
  // 4. Key-value secrets in JSON or query-like text ("password":"xxx" or password=xxx)
  out = out.replace(
    /("(?:[A-Za-z0-9_.-]*(?:pass(?:word|wd)?|pwd|secret(?:_?key)?|private_?key|api_?secret|client_?secret|app_?secret|access_?key_?secret)[A-Za-z0-9_.-]*)"\s*:\s*")([^"\\]*(?:\\.[^"\\]*)*)(")/gi,
    (_full, prefix: string, _val: string, suffix: string) =>
      `${prefix}[REDACTED_SECRET]${suffix}`
  );
  out = out.replace(
    /(\b(?:pass(?:word|wd)?|pwd|secret(?:_?key)?|api_?secret|client_?secret|access_?key_?secret|token|authorization)=)([^&\s]+)/gi,
    (_full, prefix: string) => `${prefix}[REDACTED_SECRET]`
  );
  // 5. China ID cards (checksum validated)
  out = out.replace(CHINA_ID_GLOBAL, (m) =>
    isValidChinaIdCard(m) ? maskValue("china_id_card", m) : m
  );
  // 6. Bank cards (Luhn validated)
  out = out.replace(BANK_CARD_GLOBAL, (m) =>
    isValidBankCardLuhn(m) ? maskValue("bank_card", m) : m
  );
  // 7. China mobile phone numbers
  out = out.replace(CN_PHONE_GLOBAL, (m) => maskValue("cn_phone", m));
  // 8. Emails
  out = out.replace(EMAIL_GLOBAL, (m) => maskValue("email", m));

  return out;
}

/**
 * Recursively sanitizes a JSON value so no plaintext secrets/PII survive.
 */
export function sanitizeJsonValue(value: unknown, fieldKey?: string): unknown {
  if (typeof value === "string") {
    if (fieldKey && PASSWORD_KEY_REGEX.test(fieldKey)) {
      return "[REDACTED_PASSWORD]";
    }
    if (fieldKey && SECRET_KEY_REGEX.test(fieldKey)) {
      return "[REDACTED_SECRET]";
    }
    return sanitizeText(value);
  }
  if (Array.isArray(value)) {
    return value.map((item) => sanitizeJsonValue(item, fieldKey));
  }
  if (value !== null && typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      out[k] = sanitizeJsonValue(v, k);
    }
    return out;
  }
  return value;
}

function addFindingAggregate(
  map: Map<string, IngestFinding>,
  direction: FindingDirection,
  jsonPath: string,
  match: DetectedMatch
): void {
  const key = `${direction}::${jsonPath}::${match.dataType}`;
  const existing = map.get(key);
  if (existing) {
    existing.matchedCount += 1;
  } else {
    map.set(key, {
      direction,
      jsonPath,
      dataType: match.dataType,
      level: match.level,
      matchedCount: 1,
      maskedSample: match.maskedSample,
    });
  }
}

/**
 * Walks a parsed JSON payload, returning aggregated masked findings (collapsing array indices to `[*]`)
 * and unique flattened key paths.
 */
export function inspectJsonPayload(
  payload: unknown,
  direction: FindingDirection,
  distinctPhones?: Set<string>,
): { findings: IngestFinding[]; keys: string[]; maskedPayload: unknown } {
  const findingMap = new Map<string, IngestFinding>();
  const keySet = new Set<string>();

  function walk(node: unknown, path: string, fieldKey?: string): unknown {
    if (typeof node === "string") {
      const detected = detectSensitiveInString(node, fieldKey, distinctPhones);
      for (const match of detected) {
        addFindingAggregate(findingMap, direction, path, match);
      }
      if (fieldKey && PASSWORD_KEY_REGEX.test(fieldKey)) {
        return "[REDACTED_PASSWORD]";
      }
      if (fieldKey && SECRET_KEY_REGEX.test(fieldKey)) {
        return "[REDACTED_SECRET]";
      }
      return sanitizeText(node);
    }
    if (typeof node === "number") {
      const asStr = String(node);
      if (asStr.length >= 11) {
        const detected = detectSensitiveInString(asStr, fieldKey, Number.isInteger(node) ? distinctPhones : undefined).filter((match) =>
          Number.isInteger(node) || match.dataType === "password" || match.dataType === "secret_key"
        );
        for (const match of detected) {
          addFindingAggregate(findingMap, direction, path, match);
        }
        if (detected.length > 0) {
          return detected[0].maskedSample;
        }
      }
      return node;
    }
    if (Array.isArray(node)) {
      const arrayPath = `${path}[*]`;
      return node.map((item) => walk(item, arrayPath, fieldKey));
    }
    if (node !== null && typeof node === "object") {
      const maskedObj: Record<string, unknown> = {};
      for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
        const nextPath = path === "$" ? `$.${k}` : `${path}.${k}`;
        keySet.add(nextPath);
        maskedObj[k] = walk(v, nextPath, k);
      }
      return maskedObj;
    }
    return node;
  }

  const maskedPayload = walk(payload, "$");
  return {
    findings: Array.from(findingMap.values()),
    keys: Array.from(keySet).slice(0, 500),
    maskedPayload,
  };
}

/**
 * Inspects a raw string body (JSON or plain text) for findings, key paths, and a masked snippet.
 */
export function inspectBodyText(
  bodyText: string | undefined | null,
  direction: FindingDirection,
  maxSnippetLength: number = 1024
): { findings: IngestFinding[]; keys: string[]; maskedSnippet: string; distinctPhoneCount: number } {
  if (!bodyText || !bodyText.trim()) {
    return { findings: [], keys: [], maskedSnippet: "", distinctPhoneCount: 0 };
  }

  const distinctPhones = direction === "response_body" ? new Set<string>() : undefined;
  const trimmed = bodyText.trim();
  if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
    try {
      const parsed = JSON.parse(trimmed) as unknown;
      const { findings, keys, maskedPayload } = inspectJsonPayload(
        parsed,
        direction,
        distinctPhones,
      );
      const serialized = sanitizeText(JSON.stringify(maskedPayload));
      return {
        findings,
        keys,
        maskedSnippet: serialized.slice(0, maxSnippetLength),
        distinctPhoneCount: distinctPhones?.size ?? 0,
      };
    } catch {
      // fall back to text scanning
      distinctPhones?.clear();
    }
  }

  const findingMap = new Map<string, IngestFinding>();
  for (const match of detectSensitiveInString(trimmed, undefined, distinctPhones)) {
    addFindingAggregate(findingMap, direction, "$raw", match);
  }
  const sanitized = sanitizeText(trimmed);
  return {
    findings: Array.from(findingMap.values()),
    keys: [],
    maskedSnippet: sanitized.slice(0, maxSnippetLength),
    distinctPhoneCount: distinctPhones?.size ?? 0,
  };
}

function inferAuthTypeAndActor(
  headers: Array<{ name: string; value: string }>,
  sourceIp: string
): { authType: AuthType; actorHash: string } {
  let authHeader = "";
  let cookieHeader = "";
  let apiKeyHeader = "";

  for (const h of headers) {
    const lower = h.name.toLowerCase();
    if (lower === "authorization") authHeader = h.value;
    else if (lower === "cookie") cookieHeader = h.value;
    else if (lower === "x-api-key" || lower === "api-key")
      apiKeyHeader = h.value;
  }

  if (authHeader) {
    if (/^bearer\s+/i.test(authHeader)) {
      return {
        authType: "bearer",
        actorHash: `act_${sha256Short(`bearer:${authHeader}`, 20)}`,
      };
    }
    if (/^basic\s+/i.test(authHeader)) {
      return {
        authType: "basic",
        actorHash: `act_${sha256Short(`basic:${authHeader}`, 20)}`,
      };
    }
    return {
      authType: "api_key",
      actorHash: `act_${sha256Short(`auth:${authHeader}`, 20)}`,
    };
  }
  if (apiKeyHeader) {
    return {
      authType: "api_key",
      actorHash: `act_${sha256Short(`apikey:${apiKeyHeader}`, 20)}`,
    };
  }
  if (cookieHeader) {
    return {
      authType: "cookie",
      actorHash: `act_${sha256Short(`cookie:${cookieHeader}`, 20)}`,
    };
  }

  return {
    authType: "none",
    actorHash: sourceIp
      ? `act_${sha256Short(`ip:${sourceIp}`, 20)}`
      : "act_anonymous",
  };
}

interface HarNameValue {
  name: string;
  value: string;
}

interface HarEntry {
  startedDateTime?: string;
  serverIPAddress?: string;
  time?: number;
  request?: {
    method?: string;
    url?: string;
    headers?: HarNameValue[];
    queryString?: HarNameValue[];
    postData?: {
      mimeType?: string;
      text?: string;
    };
  };
  response?: {
    status?: number;
    bodySize?: number;
    headers?: HarNameValue[];
    content?: {
      size?: number;
      mimeType?: string;
      text?: string;
      encoding?: string;
    };
  };
}

interface HarDocument {
  log?: {
    version?: string;
    entries?: HarEntry[];
  };
}

/**
 * Parses a HAR 1.2 JSON object (or JSON string) directly into sanitized `IngestEvent[]`.
 * Ensures zero plaintext sensitive values appear in any output field.
 */
export function parseHarToIngestEvents(harInput: unknown): IngestEvent[] {
  const doc: HarDocument =
    typeof harInput === "string"
      ? (JSON.parse(harInput) as HarDocument)
      : (harInput as HarDocument);

  const entries = doc?.log?.entries;
  if (!Array.isArray(entries)) {
    throw new Error("Invalid HAR 1.2 document: missing log.entries array");
  }

  const events: IngestEvent[] = [];

  for (const entry of entries) {
    const req = entry.request;
    const res = entry.response;
    if (!req?.url || !req?.method) continue;

    let parsedUrl: URL;
    try {
      parsedUrl = new URL(req.url);
    } catch {
      continue;
    }

    const host = parsedUrl.host.toLowerCase();
    const rawPath = parsedUrl.pathname || "/";
    const normalizedPath = normalizePath(rawPath);
    const idTokenSample = extractPathIdTokenSample(rawPath);
    const headers = Array.isArray(req.headers) ? req.headers : [];
    const sourceIp = ""; // HAR serverIPAddress is the destination.
    const { authType, actorHash } = inferAuthTypeAndActor(headers, sourceIp);

    const findingMap = new Map<string, IngestFinding>();

    // 1. Inspect Query parameters
    const queryPairs: HarNameValue[] =
      Array.isArray(req.queryString) && req.queryString.length > 0
        ? req.queryString
        : Array.from(parsedUrl.searchParams.entries()).map(([name, value]) => ({
            name,
            value,
          }));

    const repeatedCacheBuster = isMirroredCacheBuster(host,
      queryPairs.filter(q => q.name === "_cb").map(q => q.value),
      headers.filter(h => h.name.toLowerCase() === "origin").map(h => h.value));
    const queryKeys: string[] = [];
    const maskedQueryParts: string[] = [];
    for (const q of queryPairs) {
      queryKeys.push(q.name);
      const qMatches = detectSensitiveInString(q.value, q.name);
      for (const m of qMatches) {
        if (repeatedCacheBuster && q.name === "_cb" && m.dataType === "bank_card") continue;
        addFindingAggregate(findingMap, "query", `$.query.${q.name}`, m);
      }
      const maskedVal =
        PASSWORD_KEY_REGEX.test(q.name)
          ? "[REDACTED_PASSWORD]"
          : SECRET_KEY_REGEX.test(q.name)
            ? "[REDACTED_SECRET]"
            : sanitizeText(q.value);
      maskedQueryParts.push(`${q.name}=${maskedVal}`);
    }

    // 2. Inspect non-standard Headers (excluding standard Authorization/Cookie auth carriers unless leaking keys)
    const headerKeys: string[] = [];
    let contentType = req.postData?.mimeType || "";
    for (const h of headers) {
      const lower = h.name.toLowerCase();
      headerKeys.push(lower);
      if (!contentType && lower === "content-type") {
        contentType = h.value;
      }
      if (lower === "authorization" || lower === "cookie") continue;
      // A complete signature or nonce is opaque, even if it contains a run of digits.
      if (
        (lower === "x-management-signature" && MANAGEMENT_SIGNATURE_REGEX.test(h.value.trim())) ||
        (lower === "x-management-nonce" && MANAGEMENT_NONCE_REGEX.test(h.value.trim()))
      ) {
        continue;
      }
      for (const m of detectSensitiveInString(h.value, h.name)) {
        if (m.dataType === "cn_phone" && isTraceIdentifier(lower, h.value)) continue;
        if (repeatedCacheBuster && lower === "origin" && m.dataType === "bank_card") continue;
        addFindingAggregate(findingMap, "header", `$.header.${lower}`, m);
      }
    }

    // 3. Inspect Request Body
    const reqBodyResult = inspectBodyText(req.postData?.text, "request_body");
    for (const f of reqBodyResult.findings) {
      const key = `${f.direction}::${f.jsonPath}::${f.dataType}`;
      const existing = findingMap.get(key);
      if (existing) existing.matchedCount += f.matchedCount;
      else findingMap.set(key, { ...f });
    }

    // 4. Inspect Response Body (decode base64 if HAR encoded it)
    let rawResText = res?.content?.text || "";
    if (rawResText && res?.content?.encoding === "base64") {
      try {
        rawResText = Buffer.from(rawResText, "base64").toString("utf8");
      } catch {
        rawResText = "";
      }
    }
    const resBodyResult = inspectBodyText(rawResText, "response_body", 2048);
    const knownPolicy = isReviewedPasswordPolicyResponse(host, req.method.toUpperCase(), rawPath, res?.status ?? 0, rawResText);
    for (const f of resBodyResult.findings) {
      if (knownPolicy && isPasswordPolicyFinding(f)) continue;
      const key = `${f.direction}::${f.jsonPath}::${f.dataType}`;
      const existing = findingMap.get(key);
      if (existing) existing.matchedCount += f.matchedCount;
      else findingMap.set(key, { ...f });
    }

    const statusCode =
      typeof res?.status === "number" && res.status >= 100 && res.status <= 599
        ? res.status
        : 200;
    const responseBytes = Math.max(
      0,
      res?.content?.size ?? res?.bodySize ?? Buffer.byteLength(rawResText, "utf8")
    );

    const occurredAt =
      entry.startedDateTime && !Number.isNaN(Date.parse(entry.startedDateTime))
        ? new Date(entry.startedDateTime).toISOString()
        : new Date().toISOString();

    const findings = Array.from(findingMap.values());
    const responseContentType = (res?.content?.mimeType || res?.headers?.find(h=>h.name.toLowerCase()==="content-type")?.value || "")
        .split(";")[0].trim().toLowerCase().slice(0,128);
    const securitySignals = detectWebSecuritySignals({
      responseContentType,
      method: req.method.toUpperCase(),
      rawPath,
      query: queryPairs,
      headers,
      requestBody: req.postData?.text,
      responseBody: rawResText,
      statusCode,
      authType,
    });
    const traversal = securitySignals.some((signal) => signal.signalType === "path_traversal");
    const traversalResponse = traversal ? observeTraversalResponse(
      `${rawPath}\n${queryPairs.map(({ value }) => value).join("\n")}`,
      rawResText,
      [req.url, req.postData?.text, ...queryPairs.map(({ value }) => value), ...headers.map(({ value }) => value)].join("\n"),
      responseBytes <= Buffer.byteLength(rawResText, "utf8"),
    ) : undefined;

    let ephemeralRaw: { requestSnippet?: string; responseSnippet?: string } | undefined;
    if (findings.length > 0 || securitySignals.length > 0) {
      const rawQuery = queryPairs.map((q) => `${q.name}=${q.value}`).join("&");
      const rawHeaders: Record<string, string> = {};
      for (const h of headers) {
        rawHeaders[h.name] = h.value;
      }
      const rawReqBody = req.postData?.text ?? "";
      let parsedReqBody: unknown = rawReqBody || undefined;
      if (
        rawReqBody &&
        (rawReqBody.trim().startsWith("{") || rawReqBody.trim().startsWith("["))
      ) {
        try {
          parsedReqBody = JSON.parse(rawReqBody);
        } catch {
          parsedReqBody = rawReqBody;
        }
      }
      const rawRequestObj: Record<string, unknown> = {
        method: req.method.toUpperCase(),
        url: req.url,
        ...(rawQuery ? { query: rawQuery } : {}),
        ...(Object.keys(rawHeaders).length > 0 ? { headers: rawHeaders } : {}),
        ...(parsedReqBody !== undefined ? { body: parsedReqBody } : {}),
      };
      const requestSnippet = JSON.stringify(rawRequestObj).slice(0, 8192);
      const responseSnippet = rawResText.slice(0, 8192);
      ephemeralRaw = {
        ...(requestSnippet ? { requestSnippet } : {}),
        ...(responseSnippet ? { responseSnippet } : {}),
      };
    }

    events.push({
      occurredAt,
      host,
      method: req.method.toUpperCase(),
      rawPath: sanitizeText(rawPath),
      normalizedPath,
      statusCode,
      authType,
      sourceIp,
      actorHash,
      responseBytes,
      responseContentType,
      responseDistinctPhoneCount: resBodyResult.distinctPhoneCount,
      idTokenSample,
      findings,
      securitySignals,
      attackTrace: {
        targetIp: typeof entry.serverIPAddress==="string" ? entry.serverIPAddress.slice(0,64) : undefined,
        targetPort: Number(parsedUrl.port) || (parsedUrl.protocol==="https:" ? 443 : 80),
        durationMs: typeof entry.time==="number" && entry.time>=0 && Number.isFinite(entry.time) ? entry.time : undefined,
        userAgent: headers.find(h=>h.name.toLowerCase()==="user-agent")?.value?.slice(0,1024),
        xff: headers.filter(h=>h.name.toLowerCase()==="x-forwarded-for").map(h=>h.value).join(",").slice(0,1024),
        realIp: headers.find(h=>h.name.toLowerCase()==="x-real-ip")?.value?.slice(0,64),
        requestId: headers.find(h=>h.name.toLowerCase()==="x-request-id")?.value?.slice(0,128),
        traceparent: headers.find(h=>h.name.toLowerCase()==="traceparent")?.value?.slice(0,128),
      },
      ...(traversalResponse ? { traversalResponse } : {}),
      maskedRequest: {
        queryKeys: Array.from(new Set(queryKeys)),
        headerKeys: Array.from(new Set(headerKeys)),
        maskedQuery: sanitizeText(maskedQueryParts.join("&")).slice(0, 2048),
        contentType: contentType.slice(0, 256),
      },
      maskedResponseSnippet: resBodyResult.maskedSnippet,
      requestKeys: reqBodyResult.keys,
      responseKeys: resBodyResult.keys,
      ...(ephemeralRaw ? { ephemeralRaw } : {}),
    });
  }

  return events;
}
