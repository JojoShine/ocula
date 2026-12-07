import { describe, expect, it } from "vitest";
import {
  detectSensitiveInString,
  extractPathIdTokenSample,
  inspectBodyText,
  isValidBankCardLuhn,
  isValidChinaIdCard,
  maskValue,
  normalizePath,
  parseHarToIngestEvents,
  sanitizeJsonValue,
  sanitizeText,
} from "../detector";

const VALID_ID_CARD_X = "11010519491231002X";
const VALID_ID_CARD_NUM = "110101199003074514";
const INVALID_ID_CARD_BAD_CHECK = "110101199003074515";
const INVALID_ID_CARD_BAD_DATE = "110101199902294510";

const VALID_BANK_CARD = "4532015112830366";
const INVALID_BANK_CARD = "4532015112830367";
const ALL_SAME_BANK_CARD = "4444444444444444";

const SAMPLE_PHONE = "13812345678";
const SAMPLE_EMAIL = "alice.wang@ocula-sec.example";
const SAMPLE_ALIYUN_AK = "LTAI5t9XyZ1234567890AbCd";
const SAMPLE_AWS_AK = "AKIAIOSFODNN7EXAMPLE";
const SAMPLE_PRIVATE_KEY =
  "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA7VZnSecretMaterial998877\n-----END RSA PRIVATE KEY-----";
const SAMPLE_JWT =
  "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwicm9sZSI6ImFkbWluIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
const SAMPLE_PASSWORD = "SuperSecret!Pass#2026";
const SAMPLE_SECRET_KEY = "sk_live_9876543210abcdef_secret";

describe("detector.ts", () => {
  it("ignores PII patterns inside a full management signature in HAR request headers", () => {
    const signature = `a${SAMPLE_PHONE}F${VALID_BANK_CARD}${"b".repeat(35)}`;
    const request = {
      method: "GET",
      url: "https://api.example.com/health",
      headers: [
        { name: "X-Management-Signature", value: signature },
        { name: "X-Management-Nonce", value: `a${SAMPLE_PHONE}b${VALID_BANK_CARD}abc` },
      ],
    };
    const [event] = parseHarToIngestEvents({ log: { entries: [{ request }] } });
    expect(event.findings).toEqual([]);
    expect(event.authType).toBe("none");
    expect(event.maskedRequest?.headerKeys).toContain("x-management-signature");
    expect(event.ephemeralRaw).toBeUndefined();

    request.headers.push(
      { name: "X-Management-Signature", value: SAMPLE_PHONE },
      { name: "X-Contact", value: SAMPLE_PHONE }
    );
    const response = { content: { text: JSON.stringify({ card: VALID_BANK_CARD }) } };
    const [mixedEvent] = parseHarToIngestEvents({ log: { entries: [{ request, response }] } });
    expect(mixedEvent.findings.map(({ direction, jsonPath, dataType, matchedCount }) =>
      [direction, jsonPath, dataType, matchedCount]
    )).toEqual([
      ["header", "$.header.x-management-signature", "cn_phone", 1],
      ["header", "$.header.x-contact", "cn_phone", 1],
      ["response_body", "$.card", "bank_card", 1],
    ]);
  });

  it("ignores phone-like decimal digits in JSON measurements while detecting numeric phone and password fields", () => {
    const { findings } = inspectBodyText(
      '{"durationSum":11.13812345678,"phone":13812345678,"password":11.13812345678}',
      "response_body"
    );
    expect(findings.map(({ jsonPath, dataType }) => [jsonPath, dataType])).toEqual([
      ["$.phone", "cn_phone"],
      ["$.password", "password"],
    ]);
  });

  describe("normalizePath & extractPathIdTokenSample", () => {
    it("collapses numeric IDs, snowflake IDs, UUIDs, hex hashes, and strips query/hash", () => {
      expect(normalizePath("/api/v1/users/12345/orders/9876543210123456789?page=1#top")).toBe(
        "/api/v1/users/{id}/orders/{id}"
      );
      expect(
        normalizePath("/api/v2/invoices/550e8400-e29b-41d4-a716-446655440000/download")
      ).toBe("/api/v2/invoices/{uuid}/download");
      expect(normalizePath("/api/files/507f1f77bcf86cd799439011/meta")).toBe(
        "/api/files/{id}/meta"
      );
      expect(normalizePath("https://api.example.com/v1/items/AbCdEf1234567890GhIjKlMnOp")).toBe(
        "/v1/items/{id}"
      );
      expect(normalizePath("")).toBe("/");
      expect(normalizePath("/health")).toBe("/health");
    });

    it("produces stable irreversible idTokenSample for dynamic paths and null for static paths", () => {
      const tokenA = extractPathIdTokenSample("/api/v1/users/10001");
      const tokenB = extractPathIdTokenSample("/api/v1/users/10002");
      expect(tokenA).toMatch(/^id_[0-9a-f]{16}$/);
      expect(tokenB).toMatch(/^id_[0-9a-f]{16}$/);
      expect(tokenA).not.toBe(tokenB);
      expect(tokenA).not.toContain("10001");
      expect(extractPathIdTokenSample("/api/v1/users/list")).toBeNull();
    });
  });

  describe("China ID card & Bank card checksums", () => {
    it("validates China ID card GB 11643-1999 checksum and calendar date", () => {
      expect(isValidChinaIdCard(VALID_ID_CARD_X)).toBe(true);
      expect(isValidChinaIdCard(VALID_ID_CARD_X.toLowerCase())).toBe(true);
      expect(isValidChinaIdCard(VALID_ID_CARD_NUM)).toBe(true);
      expect(isValidChinaIdCard(INVALID_ID_CARD_BAD_CHECK)).toBe(false);
      expect(isValidChinaIdCard(INVALID_ID_CARD_BAD_DATE)).toBe(false);
      expect(isValidChinaIdCard("123456789012345678")).toBe(false);
    });

    it("validates Bank card Luhn checksum and rejects invalid/degenerate numbers", () => {
      expect(isValidBankCardLuhn(VALID_BANK_CARD)).toBe(true);
      expect(isValidBankCardLuhn("4532-0151-1283-0366")).toBe(true);
      expect(isValidBankCardLuhn(INVALID_BANK_CARD)).toBe(false);
      expect(isValidBankCardLuhn(ALL_SAME_BANK_CARD)).toBe(false);
      expect(isValidBankCardLuhn("1234567890123456")).toBe(false);
    });
  });

  describe("mandatory irreversible masking for all sensitive data types", () => {
    it("masks every sensitive type so zero raw plaintext remains", () => {
      const cases: Array<{ type: string; raw: string; forbiddenSubstrings: string[] }> = [
        {
          type: "china_id_card",
          raw: VALID_ID_CARD_NUM,
          forbiddenSubstrings: [VALID_ID_CARD_NUM, "19900307", "4514"],
        },
        {
          type: "bank_card",
          raw: VALID_BANK_CARD,
          forbiddenSubstrings: [VALID_BANK_CARD, "01511283"],
        },
        {
          type: "cn_phone",
          raw: SAMPLE_PHONE,
          forbiddenSubstrings: [SAMPLE_PHONE, "1234"],
        },
        {
          type: "email",
          raw: SAMPLE_EMAIL,
          forbiddenSubstrings: [SAMPLE_EMAIL, "alice.wang"],
        },
        {
          type: "aliyun_ak",
          raw: SAMPLE_ALIYUN_AK,
          forbiddenSubstrings: [SAMPLE_ALIYUN_AK, "5t9XyZ1234567890"],
        },
        {
          type: "aws_ak",
          raw: SAMPLE_AWS_AK,
          forbiddenSubstrings: [SAMPLE_AWS_AK, "IOSFODNN7EXAM"],
        },
        {
          type: "private_key",
          raw: SAMPLE_PRIVATE_KEY,
          forbiddenSubstrings: [SAMPLE_PRIVATE_KEY, "MIIEpAIBAAKCAQEA7VZnSecretMaterial998877"],
        },
        {
          type: "jwt",
          raw: SAMPLE_JWT,
          forbiddenSubstrings: [SAMPLE_JWT, "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"],
        },
        {
          type: "password",
          raw: SAMPLE_PASSWORD,
          forbiddenSubstrings: [SAMPLE_PASSWORD, "SuperSecret"],
        },
        {
          type: "secret_key",
          raw: SAMPLE_SECRET_KEY,
          forbiddenSubstrings: [SAMPLE_SECRET_KEY, "sk_live_9876543210"],
        },
      ];

      for (const item of cases) {
        const masked = maskValue(item.type, item.raw);
        expect(masked).not.toBe(item.raw);
        for (const forbidden of item.forbiddenSubstrings) {
          expect(masked).not.toContain(forbidden);
        }
      }
    });

    it("detects and redacts all high-sensitivity payloads in JSON and plain text with zero plaintext leakage", () => {
      const rawPayload = {
        idCard: VALID_ID_CARD_NUM,
        bankCard: VALID_BANK_CARD,
        phone: SAMPLE_PHONE,
        email: SAMPLE_EMAIL,
        aliyunAk: SAMPLE_ALIYUN_AK,
        awsAk: SAMPLE_AWS_AK,
        pem: SAMPLE_PRIVATE_KEY,
        token: SAMPLE_JWT,
        password: SAMPLE_PASSWORD,
        api_secret: SAMPLE_SECRET_KEY,
        fakeId: INVALID_ID_CARD_BAD_CHECK,
        fakeCard: INVALID_BANK_CARD,
      };

      const { findings, maskedSnippet } = inspectBodyText(
        JSON.stringify(rawPayload),
        "response_body",
        4096
      );
      const types = new Set(findings.map((f) => f.dataType));

      expect(types.has("china_id_card")).toBe(true);
      expect(types.has("bank_card")).toBe(true);
      expect(types.has("cn_phone")).toBe(true);
      expect(types.has("email")).toBe(true);
      expect(types.has("aliyun_ak")).toBe(true);
      expect(types.has("aws_ak")).toBe(true);
      expect(types.has("private_key")).toBe(true);
      expect(types.has("jwt")).toBe(true);
      expect(types.has("password")).toBe(true);
      expect(types.has("secret_key")).toBe(true);

      const allRawSecrets = [
        VALID_ID_CARD_NUM,
        VALID_BANK_CARD,
        SAMPLE_PHONE,
        SAMPLE_EMAIL,
        SAMPLE_ALIYUN_AK,
        SAMPLE_AWS_AK,
        "MIIEpAIBAAKCAQEA7VZnSecretMaterial998877",
        SAMPLE_JWT,
        SAMPLE_PASSWORD,
        SAMPLE_SECRET_KEY,
      ];

      const serializedFindings = JSON.stringify(findings);
      const sanitizedJsonStr = JSON.stringify(sanitizeJsonValue(rawPayload));
      const sanitizedRawStr = sanitizeText(JSON.stringify(rawPayload));

      for (const secret of allRawSecrets) {
        expect(maskedSnippet).not.toContain(secret);
        expect(serializedFindings).not.toContain(secret);
        expect(sanitizedJsonStr).not.toContain(secret);
        expect(sanitizedRawStr).not.toContain(secret);
      }

      // Invalid ID card / bank card should not trigger false positives
      expect(detectSensitiveInString(INVALID_ID_CARD_BAD_CHECK)).toHaveLength(0);
      expect(detectSensitiveInString(INVALID_BANK_CARD)).toHaveLength(0);
    });
  });

  describe("parseHarToIngestEvents", () => {
    it("parses HAR 1.2 entries into sanitized IngestEvents with zero plaintext leakage", () => {
      const responseJson = JSON.stringify({
        user: {
          idCard: VALID_ID_CARD_X,
          phone: SAMPLE_PHONE,
          bankCard: VALID_BANK_CARD,
          password: SAMPLE_PASSWORD,
        },
      });
      const har = {
        log: {
          version: "1.2",
          entries: [
            {
              startedDateTime: "2026-12-06T08:00:00.000Z",
              serverIPAddress: "10.0.0.8",
              request: {
                method: "GET",
                url: `https://api.corp.local/v1/users/99881?phone=${SAMPLE_PHONE}&password=${encodeURIComponent(SAMPLE_PASSWORD)}`,
                headers: [
                  { name: "Authorization", value: `Bearer ${SAMPLE_JWT}` },
                  { name: "X-Debug-Key", value: SAMPLE_ALIYUN_AK },
                ],
                queryString: [
                  { name: "phone", value: SAMPLE_PHONE },
                  { name: "password", value: SAMPLE_PASSWORD },
                ],
              },
              response: {
                status: 200,
                bodySize: responseJson.length,
                content: {
                  size: responseJson.length,
                  mimeType: "application/json",
                  text: Buffer.from(responseJson, "utf8").toString("base64"),
                  encoding: "base64",
                },
              },
            },
          ],
        },
      };

      const events = parseHarToIngestEvents(har);
      expect(events).toHaveLength(1);

      const ev = events[0];
      expect(ev.host).toBe("api.corp.local");
      expect(ev.method).toBe("GET");
      expect(ev.normalizedPath).toBe("/v1/users/{id}");
      expect(ev.authType).toBe("bearer");
      expect(ev.idTokenSample).toMatch(/^id_[0-9a-f]{16}$/);
      expect(ev.findings.some((f) => f.direction === "query" && f.dataType === "cn_phone")).toBe(
        true
      );
      expect(ev.findings.some((f) => f.direction === "query" && f.dataType === "password")).toBe(
        true
      );
      expect(
        ev.findings.some((f) => f.direction === "header" && f.dataType === "aliyun_ak")
      ).toBe(true);
      expect(
        ev.findings.some((f) => f.direction === "response_body" && f.dataType === "china_id_card")
      ).toBe(true);

      const { ephemeralRaw, ...persistedEvent } = ev;
      const serialized = JSON.stringify(persistedEvent);
      for (const secret of [
        VALID_ID_CARD_X,
        SAMPLE_PHONE,
        VALID_BANK_CARD,
        SAMPLE_PASSWORD,
        SAMPLE_JWT,
        SAMPLE_ALIYUN_AK,
      ]) {
        expect(serialized).not.toContain(secret);
      }
      expect(ephemeralRaw?.requestSnippet).toContain(SAMPLE_PHONE);
      expect(ephemeralRaw?.responseSnippet).toContain(VALID_ID_CARD_X);
    });

    it("throws on malformed HAR documents", () => {
      expect(() => parseHarToIngestEvents({})).toThrow(/Invalid HAR 1\.2/);
    });
  });
});
