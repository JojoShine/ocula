package detector

import (
	"strings"
	"testing"

	"ocula/agent/internal/protocol"
)

func TestSessionCredentialRedaction(t *testing.T) {
	for _, raw := range []string{
		`{"accessToken":"opaqueValue","refresh_token":"opaqueValue","expiresIn":900}`,
		`{"data":[{"SESSION-TOKEN":["opaqueValue"]},{"refresh\u0054oken":"opaqueValue"}]}`,
		`{"sessionId":"opaqueValue`,
		`{"access_token":"opa\"queValue","cookie":"opaqueValue"}`,
		`refreshToken=opaqueValue&sessionToken=opaqueValue`,
	} {
		_, _, snippet := InspectBodyText(raw, protocol.DirectionResponseBody, 4096)
		if strings.Contains(snippet, "queValue") {
			t.Fatal("credential value survived masking")
		}
	}
	_, keys, snippet := InspectBodyText(`{"accessToken":"opaqueValue","refreshToken":"opaqueValue","expiresIn":900}`, protocol.DirectionResponseBody, 4096)
	if len(keys) != 3 || !strings.Contains(snippet, `"expiresIn":900`) || strings.Count(snippet, "[REDACTED_SECRET]") != 2 {
		t.Fatal("missing safe session metadata")
	}
}
