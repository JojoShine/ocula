import crypto from "node:crypto";
import type { PrismaClient } from "@prisma/client";
import prisma from "./prisma";

const DEFAULT_TTL_SEC = 30 * 60; // 30 minutes (legacy in-memory vault)
const DEFAULT_MAX_ENTRIES = 500;
const MAX_SNIPPET_LENGTH = 12_000;
const MAX_PERSISTENT_FIELD_LENGTH = 8_192;
const DEFAULT_VAULT_TTL_DAYS = 30;
const DEFAULT_LOCAL_VAULT_SECRET = "ocula-local-dev-vault-key-change-in-prod";
const KEY_DERIVATION_DOMAIN = "ocula-evidence-vault-v1:";
const MS_PER_DAY = 86_400_000;

export interface EphemeralRawPayload {
  requestSnippet?: string;
  responseSnippet?: string;
  requestHeaders?: Record<string, string>;
  queryString?: string;
  requestBody?: string;
  responseHeaders?: Record<string, string>;
  responseBody?: string;
}

export interface EphemeralRawEntry {
  requestSnippet: string;
  responseSnippet: string;
  requestHeaders?: Record<string, string>;
  queryString?: string;
  requestBody?: string;
  responseHeaders?: Record<string, string>;
  responseBody?: string;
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
  maxLen: number
): Record<string, string> | undefined {
  if (!headers || typeof headers !== "object") return undefined;
  const out: Record<string, string> = {};
  let totalChars = 0;
  for (const [k, v] of Object.entries(headers)) {
    if (typeof v !== "string") continue;
    const key = k.slice(0, 256);
    const val = v.slice(0, maxLen);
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
  if (typeof payload.requestSnippet === "string" && payload.requestSnippet.length > 0) {
    out.requestSnippet = payload.requestSnippet.slice(0, MAX_PERSISTENT_FIELD_LENGTH);
  }
  if (typeof payload.responseSnippet === "string" && payload.responseSnippet.length > 0) {
    out.responseSnippet = payload.responseSnippet.slice(0, MAX_PERSISTENT_FIELD_LENGTH);
  }
  const reqHeaders = truncateHeadersRecord(payload.requestHeaders, MAX_PERSISTENT_FIELD_LENGTH);
  if (reqHeaders) {
    out.requestHeaders = reqHeaders;
  }
  if (typeof payload.queryString === "string" && payload.queryString.length > 0) {
    out.queryString = payload.queryString.slice(0, MAX_PERSISTENT_FIELD_LENGTH);
  }
  if (typeof payload.requestBody === "string" && payload.requestBody.length > 0) {
    out.requestBody = payload.requestBody.slice(0, MAX_PERSISTENT_FIELD_LENGTH);
  }
  const respHeaders = truncateHeadersRecord(payload.responseHeaders, MAX_PERSISTENT_FIELD_LENGTH);
  if (respHeaders) {
    out.responseHeaders = respHeaders;
  }
  if (typeof payload.responseBody === "string" && payload.responseBody.length > 0) {
    out.responseBody = payload.responseBody.slice(0, MAX_PERSISTENT_FIELD_LENGTH);
  }
  return out;
}

function hasPayloadContent(payload: EphemeralRawPayload): boolean {
  return Boolean(
    payload.requestSnippet ||
      payload.responseSnippet ||
      payload.queryString ||
      payload.requestBody ||
      payload.responseBody ||
      (payload.requestHeaders && Object.keys(payload.requestHeaders).length > 0) ||
      (payload.responseHeaders && Object.keys(payload.responseHeaders).length > 0)
  );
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
  db: PrismaClient = prisma
): Promise<void> {
  if (!evidenceId) return;
  const normalized = normalizePersistentPayload(payload);
  if (!hasPayloadContent(normalized)) return;

  const blob = encryptRawPayload(normalized);
  const ttlDays = getVaultTtlDays();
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
  Map<string, { available: boolean; expiresAt: string | null; storage: "database_encrypted" }>
> {
  const result = new Map<
    string,
    { available: boolean; expiresAt: string | null; storage: "database_encrypted" }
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
        raw,
        expiresAt: record.expiresAt ? record.expiresAt.toISOString() : null,
        storage: "database_encrypted",
      };
    } catch {
      // Fall through to in-memory vault if decryption fails (e.g. key rotated)
    }
  }

  const mem = ephemeralVault.get(evidenceId);
  if (mem) {
    const raw: EphemeralRawPayload = {
      requestSnippet: mem.requestSnippet,
      responseSnippet: mem.responseSnippet,
      ...(mem.requestHeaders ? { requestHeaders: mem.requestHeaders } : {}),
      ...(mem.queryString ? { queryString: mem.queryString } : {}),
      ...(mem.requestBody ? { requestBody: mem.requestBody } : {}),
      ...(mem.responseHeaders ? { responseHeaders: mem.responseHeaders } : {}),
      ...(mem.responseBody ? { responseBody: mem.responseBody } : {}),
    };
    return {
      raw,
      expiresAt: mem.expiresAt,
      storage: "memory",
    };
  }

  return null;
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
    const requestSnippet = (payload.requestSnippet ?? "").slice(0, MAX_SNIPPET_LENGTH);
    const responseSnippet = (payload.responseSnippet ?? "").slice(0, MAX_SNIPPET_LENGTH);
    const requestHeaders = truncateHeadersRecord(payload.requestHeaders, MAX_SNIPPET_LENGTH);
    const queryString = payload.queryString ? payload.queryString.slice(0, MAX_SNIPPET_LENGTH) : undefined;
    const requestBody = payload.requestBody ? payload.requestBody.slice(0, MAX_SNIPPET_LENGTH) : undefined;
    const responseHeaders = truncateHeadersRecord(payload.responseHeaders, MAX_SNIPPET_LENGTH);
    const responseBody = payload.responseBody ? payload.responseBody.slice(0, MAX_SNIPPET_LENGTH) : undefined;

    if (
      !requestSnippet &&
      !responseSnippet &&
      !requestHeaders &&
      !queryString &&
      !requestBody &&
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
        requestSnippet,
        responseSnippet,
        ...(requestHeaders ? { requestHeaders } : {}),
        ...(queryString ? { queryString } : {}),
        ...(requestBody ? { requestBody } : {}),
        ...(responseHeaders ? { responseHeaders } : {}),
        ...(responseBody ? { responseBody } : {}),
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
        requestSnippet: parsed.requestSnippet ?? "",
        responseSnippet: parsed.responseSnippet ?? "",
        ...(parsed.requestHeaders ? { requestHeaders: parsed.requestHeaders } : {}),
        ...(parsed.queryString ? { queryString: parsed.queryString } : {}),
        ...(parsed.requestBody ? { requestBody: parsed.requestBody } : {}),
        ...(parsed.responseHeaders ? { responseHeaders: parsed.responseHeaders } : {}),
        ...(parsed.responseBody ? { responseBody: parsed.responseBody } : {}),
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
