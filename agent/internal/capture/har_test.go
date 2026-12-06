package capture

import (
	"encoding/base64"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"ocula/agent/internal/protocol"
)

func TestParseSampleHARFileAndZeroPlaintext(t *testing.T) {
	samplePath := filepath.Join("..", "..", "..", "lab", "sample.har")
	events, err := ParseHARFile(samplePath, "")
	if err != nil {
		t.Fatalf("ParseHARFile(%s) failed: %v", samplePath, err)
	}
	if len(events) != 4 {
		t.Fatalf("expected 4 events from sample.har, got %d", len(events))
	}

	// Verify normalized path and ID token on /api/v1/orders/10001
	orderEv := events[3]
	if orderEv.NormalizedPath != "/api/v1/orders/{id}" {
		t.Errorf("expected /api/v1/orders/{id}, got %q", orderEv.NormalizedPath)
	}
	if orderEv.IDTokenSample == nil || !strings.HasPrefix(*orderEv.IDTokenSample, "id_") {
		t.Errorf("expected idTokenSample on orders event, got %v", orderEv.IDTokenSample)
	}
	if orderEv.AuthType != protocol.AuthTypeBearer {
		t.Errorf("expected bearer auth on orders event, got %q", orderEv.AuthType)
	}

	// Verify zero plaintext leaks across all parsed events
	raw, err := json.Marshal(events)
	if err != nil {
		t.Fatal(err)
	}
	out := string(raw)
	forbidden := []string{
		"110105199001010010",
		"110105199001010029",
		"6222021001123459",
		"13800138001",
		"13800138000",
		"13900139001",
		"alice@demo-ocula.example.com",
		"LTAI5tDemoFakeKey98765432",
		"DemoFakeSecretValue99887766",
		"DemoFakePassword!2026",
		"mockSignaturePayload1234567890",
	}
	for _, secret := range forbidden {
		if strings.Contains(out, secret) {
			t.Errorf("HAR replay event leaked plaintext %q", secret)
		}
	}
}

func TestParseHARBase64ResponseDecoding(t *testing.T) {
	encoded := base64.StdEncoding.EncodeToString([]byte(`{"mobile":"13800138000","idCard":"110105199001010010"}`))
	har := `{
		"log": {
			"version": "1.2",
			"entries": [
				{
					"startedDateTime": "2026-12-06T05:10:00Z",
					"request": {
						"method": "GET",
						"url": "https://api.test.local/api/v1/users/550e8400-e29b-41d4-a716-446655440000"
					},
					"response": {
						"status": 200,
						"content": {
							"mimeType": "application/json",
							"encoding": "base64",
							"text": "` + encoded + `"
						}
					}
				}
			]
		}
	}`

	events, err := ParseHAR(strings.NewReader(har), "test-salt")
	if err != nil {
		t.Fatalf("ParseHAR failed: %v", err)
	}
	if len(events) != 1 {
		t.Fatalf("expected 1 event, got %d", len(events))
	}
	ev := events[0]
	if ev.NormalizedPath != "/api/v1/users/{uuid}" {
		t.Errorf("expected /api/v1/users/{uuid}, got %q", ev.NormalizedPath)
	}
	if len(ev.Findings) != 2 {
		t.Errorf("expected 2 findings from base64 response, got %+v", ev.Findings)
	}
	if strings.Contains(ev.MaskedResponseSnippet, "13800138000") || strings.Contains(ev.MaskedResponseSnippet, "110105199001010010") {
		t.Errorf("base64 decoded response leaked plaintext: %q", ev.MaskedResponseSnippet)
	}
}
