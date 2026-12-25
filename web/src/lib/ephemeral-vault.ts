import crypto from "node:crypto";
import {displayPacket} from "./risk-packet";
import type { PrismaClient } from "@prisma/client";
import prisma from "./prisma";

const DEFAULT_TTL_SEC = 30 * 60; // 30 minutes (legacy in-memory vault)
const DEFAULT_MAX_ENTRIES = 500;
const MAX_SNIPPET_LENGTH = 1_048_576;
const MAX_PERSISTENT_FIELD_LENGTH = 1_048_576;
const MAX_REQUEST_LINE_LENGTH = 8_192;
const MAX_HEADERS_TOTAL_CHARS = 65_536;
const MAX_HEADER_KEY_LENGTH = 256;
const MAX_HEADER_VALUE_LENGTH = 16_384;
const DEFAULT_VAULT_TTL_DAYS = 30;
const DEFAULT_LOCAL_VAULT_SECRET = "ocula-local-dev-vault-key-change-in-prod";
const KEY_DERIVATION_DOMAIN = "ocula-evidence-vault-v1:";
const MS_PER_DAY = 86_400_000;

export interface EphemeralRawPayload {
  maskedOnly?: boolean;
  requestLine?: string;
  requestHeaders?: Record<string, string>;
  queryString?: string;
  requestBody?: string;
  responseStatus?: number;
  responseHeaders?: Record<string, string>;
  responseBody?: string;
  requestSnippet?: string;
  responseSnippet?: string;
  truncated?: boolean;
}

export interface EphemeralRawEntry {
  requestLine?: string;
  requestHeaders?: Record<string, string>;
  queryString?: string;
  requestBody?: string;
  responseStatus?: number;
  responseHeaders?: Record<string, string>;
  responseBody?: string;
  requestSnippet: string;
  responseSnippet: string;
  truncated?: boolean;
  expiresAt: string;
}

export interface EncryptedBlob {
  algorithm: "aes-256-gcm";
  iv: string;
  authTag: string;
  ciphertext: string;
  byteLength: number;
}

interface EncryptedVaultRecord {
  iv: Buffer;
  authTag: Buffer;
  ciphertext: Buffer;
  expiresAtMs: number;
}

export interface EphemeralVaultOptions {
  ttlMs?: number;
  maxEntries?: number;
}

function resolveVaultSecret(secretOverride?: string): string {
  if (secretOverride !== undefined && secretOverride.length > 0) {
    return secretOverride;
  }
  return (
    process.env.OCULA_VAULT_KEY ||
    process.env.OCULA_SESSION_SECRET ||
    DEFAULT_LOCAL_VAULT_SECRET
  );
}

function deriveVaultKey(secretOverride?: string): Buffer {
  const secret = resolveVaultSecret(secretOverride);
  return crypto
    .createHash("sha256")
    .update(`${KEY_DERIVATION_DOMAIN}${secret}`)
    .digest();
}

export function getVaultTtlDays(): number {
  const raw = process.env.OCULA_VAULT_TTL_DAYS?.trim();
  if (raw !== undefined && raw !== "") {
    const parsed = Number(raw);
    if (Number.isFinite(parsed) && parsed >= 0) {
      return parsed;
    }
  }
  return DEFAULT_VAULT_TTL_DAYS;
}

function truncateHeadersRecord(
  headers: Record<string, string> | undefined,
  maxLen = MAX_HEADERS_TOTAL_CHARS
): Record<string, string> | undefined {
  if (!headers || typeof headers !== "object") return undefined;
  const out: Record<string, string> = {};
  let totalChars = 0;
  for (const [k, v] of Object.entries(headers)) {
    if (typeof v !== "string") continue;
    const key = k.slice(0, MAX_HEADER_KEY_LENGTH);
    const val = v.slice(0, Math.min(MAX_HEADER_VALUE_LENGTH, maxLen));
    if (totalChars + key.length + val.length > maxLen) {
      const remaining = Math.max(0, maxLen - totalChars - key.length);
      if (remaining > 0) {
        out[key] = val.slice(0, remaining);
      }
      break;
    }
    out[key] = val;
    totalChars += key.length + val.length;
  }
  return Object.keys(out).length > 0 ? out : undefined;
}

function normalizePersistentPayload(payload: EphemeralRawPayload): EphemeralRawPayload {
  const out: EphemeralRawPayload = {};
  if (payload.maskedOnly) out.maskedOnly=true;
  if (typeof payload.requestLine === "string" && payload.requestLine.length > 0) {
    out.requestLine = payload.requestLine.slice(0, MAX_REQUEST_LINE_LENGTH);
  }
  const reqHeaders = truncateHeadersRecord(payload.requestHeaders, MAX_HEADERS_TOTAL_CHARS);
  if (reqHeaders) {
    out.requestHeaders = reqHeaders;
  }
  if (typeof payload.queryString === "string" && payload.queryString.length > 0) {
    out.queryString = payload.queryString.slice(0, MAX_PERSISTENT_FIELD_LENGTH);
  }
  if (typeof payload.requestBody === "string" && payload.requestBody.length > 0) {
    out.requestBody = payload.requestBody.slice(0, MAX_PERSISTENT_FIELD_LENGTH);
  }
  if (typeof payload.responseStatus === "number" && Number.isFinite(payload.responseStatus)) {
    out.responseStatus = Math.trunc(payload.responseStatus);
  }
  const respHeaders = truncateHeadersRecord(payload.responseHeaders, MAX_HEADERS_TOTAL_CHARS);
  if (respHeaders) {
    out.responseHeaders = respHeaders;
  }
  if (typeof payload.responseBody === "string" && payload.responseBody.length > 0) {
    out.responseBody = payload.responseBody.slice(0, MAX_PERSISTENT_FIELD_LENGTH);
  }
  if (typeof payload.requestSnippet === "string" && payload.requestSnippet.length > 0) {
    out.requestSnippet = payload.requestSnippet.slice(0, MAX_PERSISTENT_FIELD_LENGTH);
  }
  if (typeof payload.responseSnippet === "string" && payload.responseSnippet.length > 0) {
    out.responseSnippet = payload.responseSnippet.slice(0, MAX_PERSISTENT_FIELD_LENGTH);
  }
  if (typeof payload.truncated === "boolean") {
    out.truncated = payload.truncated;
  }
  return out;
}

export function hasRawPayloadContent(payload: EphemeralRawPayload): boolean {
  return Boolean(
    payload.requestLine ||
      payload.requestSnippet ||
      payload.responseSnippet ||
      payload.queryString ||
      payload.requestBody ||
      payload.responseBody ||
      (typeof payload.responseStatus === "number" && Number.isFinite(payload.responseStatus)) ||
      (payload.requestHeaders && Object.keys(payload.requestHeaders).length > 0) ||
      (payload.responseHeaders && Object.keys(payload.responseHeaders).length > 0)
  );
}

function hasPayloadContent(payload: EphemeralRawPayload): boolean {
  return hasRawPayloadContent(payload);
}

function rawPayloadFromEntry(entry: EphemeralRawEntry): EphemeralRawPayload {
  return {
    ...(entry.requestLine ? { requestLine: entry.requestLine } : {}),
    ...(entry.requestHeaders ? { requestHeaders: entry.requestHeaders } : {}),
    ...(entry.queryString ? { queryString: entry.queryString } : {}),
    ...(entry.requestBody ? { requestBody: entry.requestBody } : {}),
    ...(typeof entry.responseStatus === "number" ? { responseStatus: entry.responseStatus } : {}),
    ...(entry.responseHeaders ? { responseHeaders: entry.responseHeaders } : {}),
    ...(entry.responseBody ? { responseBody: entry.responseBody } : {}),
    requestSnippet: entry.requestSnippet,
    responseSnippet: entry.responseSnippet,
    ...(typeof entry.truncated === "boolean" ? { truncated: entry.truncated } : {}),
  };
}

export function encryptRawPayload(
  payload: EphemeralRawPayload,
  secretOverride?: string
): EncryptedBlob {
  const normalized = normalizePersistentPayload(payload);
  const key = deriveVaultKey(secretOverride);
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  const plaintext = Buffer.from(JSON.stringify(normalized), "utf8");
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const authTag = cipher.getAuthTag();

  return {
    algorithm: "aes-256-gcm",
    iv: iv.toString("base64"),
    authTag: authTag.toString("base64"),
    ciphertext: ciphertext.toString("base64"),
    byteLength: plaintext.byteLength,
  };
}

export function decryptRawPayload(
  blob: Pick<EncryptedBlob, "iv" | "authTag" | "ciphertext">,
  secretOverride?: string
): EphemeralRawPayload {
  const key = deriveVaultKey(secretOverride);
  const iv = Buffer.from(blob.iv, "base64");
  const authTag = Buffer.from(blob.authTag, "base64");
  const ciphertext = Buffer.from(blob.ciphertext, "base64");

  const decipher = crypto.createDecipheriv("aes-256-gcm", key, iv);
  decipher.setAuthTag(authTag);
  const decrypted = Buffer.concat([
    decipher.update(ciphertext),
    decipher.final(),
  ]).toString("utf8");

  return JSON.parse(decrypted) as EphemeralRawPayload;
}

export async function storePersistentRawEvidence(
  evidenceId: string,
  payload: EphemeralRawPayload,
  db: Pick<PrismaClient, "evidenceVault"> = prisma,
  ttlDays = getVaultTtlDays()
): Promise<void> {
  if (!evidenceId) return;
  const normalized = normalizePersistentPayload(payload);
  if (!hasPayloadContent(normalized)) return;

  const blob = encryptRawPayload(normalized);
  const expiresAt = ttlDays > 0 ? new Date(Date.now() + ttlDays * MS_PER_DAY) : null;

  await db.evidenceVault.upsert({
    where: { evidenceId },
    create: {
      evidenceId,
      algorithm: blob.algorithm,
      iv: blob.iv,
      authTag: blob.authTag,
      ciphertext: blob.ciphertext,
      byteLength: blob.byteLength,
      expiresAt,
    },
    update: {
      algorithm: blob.algorithm,
      iv: blob.iv,
      authTag: blob.authTag,
      ciphertext: blob.ciphertext,
      byteLength: blob.byteLength,
      expiresAt,
    },
  });
}

export async function getPersistentRawEvidenceStatus(
  evidenceId: string,
  db: PrismaClient = prisma
): Promise<{
  available: boolean;
  expiresAt: string | null;
  storage: "database_encrypted" | "memory" | "none";
}> {
  if (!evidenceId) {
    return { available: false, expiresAt: null, storage: "none" };
  }

  const record = await db.evidenceVault.findUnique({
    where: { evidenceId },
    select: { expiresAt: true },
  });

  if (record) {
    if (!record.expiresAt || record.expiresAt.getTime() > Date.now()) {
      return {
        available: true,
        expiresAt: record.expiresAt ? record.expiresAt.toISOString() : null,
        storage: "database_encrypted",
      };
    }
  }

  const memExpiresAt = ephemeralVault.getExpiresAt(evidenceId);
  if (memExpiresAt !== null) {
    return {
      available: true,
      expiresAt: memExpiresAt,
      storage: "memory",
    };
  }

  return { available: false, expiresAt: null, storage: "none" };
}

export async function getBatchPersistentRawEvidenceStatus(
  evidenceIds: string[],
  db: PrismaClient = prisma
): Promise<
  Map<string, { available: boolean; expiresAt: string | null; storage: "database_encrypted" | "memory" }>
> {
  const result = new Map<
    string,
    { available: boolean; expiresAt: string | null; storage: "database_encrypted" | "memory" }
  >();

  const uniqueIds = Array.from(new Set(evidenceIds.filter((id) => Boolean(id))));
  if (uniqueIds.length === 0) {
    return result;
  }

  const now = new Date();
  const rows = await db.evidenceVault.findMany({
    where: {
      evidenceId: { in: uniqueIds },
      OR: [{ expiresAt: null }, { expiresAt: { gt: now } }],
    },
    select: {
      evidenceId: true,
      expiresAt: true,
    },
  });

  const nowMs = now.getTime();
  for (const row of rows) {
    if (row.expiresAt && row.expiresAt.getTime() <= nowMs) {
      continue;
    }
    result.set(row.evidenceId, {
      available: true,
      expiresAt: row.expiresAt ? row.expiresAt.toISOString() : null,
      storage: "database_encrypted",
    });
  }

  for (const id of uniqueIds) {
    if (result.has(id)) continue;
    const expiresAt = ephemeralVault.getExpiresAt(id);
    if (expiresAt !== null) result.set(id,{available:true,expiresAt,storage:"memory"});
  }
  return result;
}

export async function revealPersistentRawEvidence(
  evidenceId: string,
  db: PrismaClient = prisma
): Promise<{
  raw: EphemeralRawPayload;
  expiresAt: string | null;
  storage: "database_encrypted" | "memory";
} | null> {
  if (!evidenceId) return null;

  const record = await db.evidenceVault.findUnique({
    where: { evidenceId },
  });

  if (record && (!record.expiresAt || record.expiresAt.getTime() > Date.now())) {
    try {
      const raw = decryptRawPayload({
        iv: record.iv,
        authTag: record.authTag,
        ciphertext: record.ciphertext,
      });
      return {
        raw:displayPacket(raw),
        expiresAt: record.expiresAt ? record.expiresAt.toISOString() : null,
        storage: "database_encrypted",
      };
    } catch {
      // Fall through to in-memory vault if decryption fails (e.g. key rotated)
    }
  }

  const mem = ephemeralVault.get(evidenceId);
  if (mem) {
    return {
      raw: rawPayloadFromEntry(mem),
      expiresAt: mem.expiresAt,
      storage: "memory",
    };
  }

  return null;
}

export async function revealBatchPersistentRawEvidence(
  evidenceIds: string[],
  db: PrismaClient = prisma
): Promise<
  Map<
    string,
    {
      raw: EphemeralRawPayload;
      expiresAt: string | null;
      storage: "database_encrypted" | "memory";
    }
  >
> {
  const result = new Map<
    string,
    {
      raw: EphemeralRawPayload;
      expiresAt: string | null;
      storage: "database_encrypted" | "memory";
    }
  >();

  const uniqueIds = Array.from(new Set(evidenceIds.filter((id) => Boolean(id))));
  if (uniqueIds.length === 0) {
    return result;
  }

  const now = new Date();
  const nowMs = now.getTime();
  if (typeof (db as Partial<PrismaClient>).evidenceVault?.findMany === "function") {
    const rows = await db.evidenceVault.findMany({
      where: {
        evidenceId: { in: uniqueIds },
        OR: [{ expiresAt: null }, { expiresAt: { gt: now } }],
      },
    });

    for (const row of rows) {
      if (row.expiresAt && row.expiresAt.getTime() <= nowMs) {
        continue;
      }
      try {
        const raw = decryptRawPayload({
          iv: row.iv,
          authTag: row.authTag,
          ciphertext: row.ciphertext,
        });
        result.set(row.evidenceId, {
          raw:displayPacket(raw),
          expiresAt: row.expiresAt ? row.expiresAt.toISOString() : null,
          storage: "database_encrypted",
        });
      } catch {
        // Fall through to in-memory vault if decryption fails (e.g. key rotated)
      }
    }
  }

  for (const id of uniqueIds) {
    if (result.has(id)) continue;
    const mem = ephemeralVault.get(id);
    if (mem) {
      result.set(id, {
        raw: rawPayloadFromEntry(mem),
        expiresAt: mem.expiresAt,
        storage: "memory",
      });
    }
  }

  return result;
}

export async function shredPersistentRawEvidence(
  evidenceId: string,
  db: PrismaClient = prisma
): Promise<boolean> {
  if (!evidenceId) return false;

  const deletedDb = await db.evidenceVault.deleteMany({
    where: { evidenceId },
  });
  const deletedMem = ephemeralVault.delete(evidenceId);

  return deletedDb.count > 0 || deletedMem;
}

function resolveDefaultTtlMs(): number {
  const raw = process.env.OCULA_EPHEMERAL_RAW_TTL_SEC;
  if (raw) {
    const parsed = Number(raw);
    if (Number.isFinite(parsed) && parsed > 0) {
      return Math.floor(parsed * 1000);
    }
  }
  return DEFAULT_TTL_SEC * 1000;
}

/**
 * Pure process-memory AES-256-GCM encrypted ephemeral vault for short-lived
 * raw evidence snippets. Preserved for backward compatibility and in-memory tests.
 */
export class EphemeralVault {
  private readonly key: Buffer;
  private readonly store = new Map<string, EncryptedVaultRecord>();
  private readonly configuredTtlMs?: number;
  private readonly maxEntries: number;

  constructor(options: EphemeralVaultOptions = {}) {
    this.key = crypto.randomBytes(32);
    this.configuredTtlMs = options.ttlMs;
    this.maxEntries =
      options.maxEntries && options.maxEntries > 0
        ? Math.floor(options.maxEntries)
        : DEFAULT_MAX_ENTRIES;
  }

  private getTtlMs(): number {
    return this.configuredTtlMs ?? resolveDefaultTtlMs();
  }

  private evictExpired(nowMs: number): void {
    for (const [id, record] of this.store.entries()) {
      if (record.expiresAtMs <= nowMs) {
        this.store.delete(id);
      }
    }
  }

  put(evidenceId: string, payload: EphemeralRawPayload): void {
    if (!evidenceId) return;
    const requestLine = payload.requestLine ? payload.requestLine.slice(0, MAX_REQUEST_LINE_LENGTH) : undefined;
    const requestSnippet = (payload.requestSnippet ?? "").slice(0, MAX_SNIPPET_LENGTH);
    const responseSnippet = (payload.responseSnippet ?? "").slice(0, MAX_SNIPPET_LENGTH);
    const requestHeaders = truncateHeadersRecord(payload.requestHeaders, MAX_HEADERS_TOTAL_CHARS);
    const queryString = payload.queryString ? payload.queryString.slice(0, MAX_SNIPPET_LENGTH) : undefined;
    const requestBody = payload.requestBody ? payload.requestBody.slice(0, MAX_SNIPPET_LENGTH) : undefined;
    const responseStatus =
      typeof payload.responseStatus === "number" && Number.isFinite(payload.responseStatus)
        ? Math.trunc(payload.responseStatus)
        : undefined;
    const responseHeaders = truncateHeadersRecord(payload.responseHeaders, MAX_HEADERS_TOTAL_CHARS);
    const responseBody = payload.responseBody ? payload.responseBody.slice(0, MAX_SNIPPET_LENGTH) : undefined;
    const truncated = typeof payload.truncated === "boolean" ? payload.truncated : undefined;

    if (
      !requestLine &&
      !requestSnippet &&
      !responseSnippet &&
      !requestHeaders &&
      !queryString &&
      !requestBody &&
      responseStatus === undefined &&
      !responseHeaders &&
      !responseBody
    ) {
      return;
    }

    const nowMs = Date.now();
    this.evictExpired(nowMs);

    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv("aes-256-gcm", this.key, iv);
    const plaintext = Buffer.from(
      JSON.stringify({
        ...(requestLine ? { requestLine } : {}),
        ...(requestHeaders ? { requestHeaders } : {}),
        ...(queryString ? { queryString } : {}),
        ...(requestBody ? { requestBody } : {}),
        ...(responseStatus !== undefined ? { responseStatus } : {}),
        ...(responseHeaders ? { responseHeaders } : {}),
        ...(responseBody ? { responseBody } : {}),
        requestSnippet,
        responseSnippet,
        ...(truncated !== undefined ? { truncated } : {}),
      }),
      "utf8"
    );
    const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
    const authTag = cipher.getAuthTag();

    // Refresh insertion order if key already exists
    if (this.store.has(evidenceId)) {
      this.store.delete(evidenceId);
    }

    this.store.set(evidenceId, {
      iv,
      authTag,
      ciphertext,
      expiresAtMs: nowMs + this.getTtlMs(),
    });

    while (this.store.size > this.maxEntries) {
      const oldestKey = this.store.keys().next().value;
      if (oldestKey === undefined) break;
      this.store.delete(oldestKey);
    }
  }

  has(evidenceId: string): boolean {
    if (!evidenceId) return false;
    const record = this.store.get(evidenceId);
    if (!record) return false;
    if (record.expiresAtMs <= Date.now()) {
      this.store.delete(evidenceId);
      return false;
    }
    return true;
  }

  getExpiresAt(evidenceId: string): string | null {
    if (!evidenceId) return null;
    const record = this.store.get(evidenceId);
    if (!record) return null;
    if (record.expiresAtMs <= Date.now()) {
      this.store.delete(evidenceId);
      return null;
    }
    return new Date(record.expiresAtMs).toISOString();
  }

  get(evidenceId: string): EphemeralRawEntry | null {
    if (!evidenceId) return null;
    const record = this.store.get(evidenceId);
    if (!record) return null;

    if (record.expiresAtMs <= Date.now()) {
      this.store.delete(evidenceId);
      return null;
    }

    try {
      const decipher = crypto.createDecipheriv("aes-256-gcm", this.key, record.iv);
      decipher.setAuthTag(record.authTag);
      const decrypted = Buffer.concat([
        decipher.update(record.ciphertext),
        decipher.final(),
      ]).toString("utf8");
      const parsed = JSON.parse(decrypted) as EphemeralRawPayload;
      return {
        ...(parsed.requestLine ? { requestLine: parsed.requestLine } : {}),
        ...(parsed.requestHeaders ? { requestHeaders: parsed.requestHeaders } : {}),
        ...(parsed.queryString ? { queryString: parsed.queryString } : {}),
        ...(parsed.requestBody ? { requestBody: parsed.requestBody } : {}),
        ...(typeof parsed.responseStatus === "number" ? { responseStatus: parsed.responseStatus } : {}),
        ...(parsed.responseHeaders ? { responseHeaders: parsed.responseHeaders } : {}),
        ...(parsed.responseBody ? { responseBody: parsed.responseBody } : {}),
        requestSnippet: parsed.requestSnippet ?? "",
        responseSnippet: parsed.responseSnippet ?? "",
        ...(typeof parsed.truncated === "boolean" ? { truncated: parsed.truncated } : {}),
        expiresAt: new Date(record.expiresAtMs).toISOString(),
      };
    } catch {
      this.store.delete(evidenceId);
      return null;
    }
  }

  delete(evidenceId: string): boolean {
    return this.store.delete(evidenceId);
  }

  clear(): void {
    this.store.clear();
  }

  get size(): number {
    this.evictExpired(Date.now());
    return this.store.size;
  }
}

declare global {
  var __oculaEphemeralVault: EphemeralVault | undefined;
}

export const ephemeralVault: EphemeralVault =
  globalThis.__oculaEphemeralVault ?? new EphemeralVault();

globalThis.__oculaEphemeralVault = ephemeralVault;

export default ephemeralVault;
