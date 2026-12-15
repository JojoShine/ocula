import { describe, expect, it } from "vitest";
import { assessTraversal, attackObservationKey, observeTraversalResponse } from "../attack-outcome";

const path = "/example/etc/passwd";
const syntheticFile = "root:x:0:0:Fixture:/root:/bin/false\nfixture:x:1000:1000:Fixture:/home/fixture:/bin/false\n";

describe("path traversal outcomes", () => {
  it.each([200, 403, 404, 500])("keeps ordinary HTTP %i responses as attempts", (status) => {
    const response = observeTraversalResponse(path, "<html>Default response</html>", "", true);
    expect(assessTraversal(response, [], status)).toMatchObject({ outcome: "attempt", reason: "no_impact_evidence" });
  });

  it("uses matching file evidence even on an error response", () => {
    const response = observeTraversalResponse(path, syntheticFile, "", true);
    expect(assessTraversal(response, [], 404)).toMatchObject({ outcome: "impact", reason: "file_disclosed" });
  });

  it("does not promote reflected, truncated, unavailable or unrelated response content", () => {
    expect(observeTraversalResponse(path, syntheticFile, syntheticFile, true).fileDisclosed).toBe(false);
    expect(observeTraversalResponse(path, syntheticFile, "", false)).toEqual({ coverage: "truncated", fileDisclosed: false });
    expect(observeTraversalResponse(path, "", "", true)).toEqual({ coverage: "missing", fileDisclosed: false });
    expect(observeTraversalResponse("/unrelated", syntheticFile, "", true).fileDisclosed).toBe(false);
  });

  it("retains trusted denial when confirmed file impact wins", () => {
    expect(assessTraversal(undefined, ["gateway_denied"], 403)).toMatchObject({ outcome: "blocked", blocked: true });
    expect(assessTraversal(undefined, ["gateway_denied", "unauthorized_read"], 404))
      .toMatchObject({ outcome: "impact", reason: "unauthorized_read", blocked: true });
  });

  it("scopes stable request identities to the source and service", () => {
    const same = attackObservationKey("agent-a", "service-a:443", "request-a");
    expect(attackObservationKey("agent-a", "service-a:443", "request-a")).toBe(same);
    expect(attackObservationKey("agent-a", "service-b:443", "request-a")).not.toBe(same);
    expect(attackObservationKey("agent-b", "service-a:443", "request-a")).not.toBe(same);
  });
});
