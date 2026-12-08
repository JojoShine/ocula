import { describe, expect, it } from "vitest";
import { allowsRawEvidence, isCredentialSubmission } from "../credential-evidence";

describe("raw credential evidence", () => {
  it("allows full original snapshots for login and credential submissions without redaction", () => {
    expect(isCredentialSubmission("POST", "/surveys/api/auth/login")).toBe(true);
    expect(isCredentialSubmission("POST", "/api/auth")).toBe(true);
    expect(allowsRawEvidence("POST", "/surveys/api/auth/login", ["email"])).toBe(true);
    expect(allowsRawEvidence("POST", "/api/auth", [])).toBe(true);
  });

  it("allows snapshots with observed password, weak_password, or Basic credentials on any route", () => {
    expect(allowsRawEvidence("PUT", "/api/account", ["password"])).toBe(true);
    expect(allowsRawEvidence("POST", "/api/login", ["weak_password"])).toBe(true);
    expect(allowsRawEvidence("GET", "/api/internal", ["cleartext_basic_auth"])).toBe(true);
  });

  it("preserves raw evidence eligibility for unrelated facts", () => {
    expect(allowsRawEvidence("GET", "/api/reports", ["cn_phone"])).toBe(true);
    expect(allowsRawEvidence("GET", "/api/auth/me", ["email"])).toBe(true);
  });
});
