package detector

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"strings"
	"testing"
)

func TestKeyNoise(t *testing.T) {
	for _, v := range []string{"test", "default", "未配置", "${APP_SECRET}", "<your-secret>", "-----BEGIN PUBLIC KEY-----\nMIIEpAIBAAKCAQEA\n-----END PUBLIC KEY-----", "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----"} {
		f, _, masked := InspectJSONPayload(map[string]any{"privateKey": v, "appSecretEnabled": "true", "secretKeyStatus": "enabled", "secretKeyExample": "sample"}, "response_body")
		if len(f) > 0 {
			t.Errorf("ordinary metadata or placeholder produced %d hits", len(f))
		}
		if masked.(map[string]any)["privateKey"] != "[REDACTED_SECRET]" {
			t.Fatal("suppressed finding leaked value")
		}
	}
}

func TestKeyStructure(t *testing.T) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	block := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	script := "const item = \"" + strings.ReplaceAll(block, "\n", "\\n  ") + "\";"
	for _, truncated := range []bool{false, true} {
		event := BuildEvent(HTTPExchange{Host: "fixture.example", RawPath: "/static/app.js", StatusCode: 200, ResponseBody: script, Truncated: truncated})
		if len(event.Findings) != 1 || event.Findings[0].KeyEvidence != "pem_parsed" {
			t.Fatal("indented PEM in JS was not parsed")
		}
		if !truncated && event.Findings[0].ArtifactSHA256 != sha256Short(script, 64) || truncated && event.Findings[0].ArtifactSHA256 != "" {
			t.Fatal("misleading artifact digest")
		}
	}
	for _, v := range []string{block, strings.ReplaceAll(block, "\n", "\\n"), "const key = \"" + block + "\";"} {
		f, _, masked := InspectJSONPayload(map[string]any{"privateKey": v}, "response_body")
		if len(f) != 1 || f[0].KeyEvidence != "pem_parsed" || f[0].DataType != "private_key" || masked.(map[string]any)["privateKey"] != "[REDACTED_SECRET]" {
			t.Fatal("expected one masked private key")
		}
	}
}

func TestKeyClassification(t *testing.T) {
	for _, c := range []struct{ name, value, expected string }{
		{"secretKey", "aaaaaaaaaaaaaaaaaaaa", "secret_weak"},
		{"appSecret", "a1bc234d", "secret_possible"},
		{"secretKeyStatus", "aBc93Lmf1XZhF2s5jqVQm", "secret_complex"},
		{"privateKey", "-----BEGIN PRIVATE KEY-----\nMIIEpAIBAAKCAQEA", "pem_fragment"},
		{"privateKey", "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA\n-----END RSA PRIVATE KEY-----", "pem_fragment"},
		{"privateKey", "-----BEGIN ENCRYPTED PRIVATE KEY-----\nMIIEpAIBAAKCAQEA\n-----END ENCRYPTED PRIVATE KEY-----", "pem_encrypted"},
	} {
		f, _, _ := InspectJSONPayload(map[string]any{c.name: c.value}, "response_body")
		if len(f) != 1 || f[0].KeyEvidence != c.expected || strings.Contains(f[0].MaskedSample, c.value) {
			t.Errorf("incorrect classification for %s", c.expected)
		}
	}
	f, _, _ := InspectJSONPayload(map[string]any{"secretKey": []any{"aaaaaaaaaaaa", "aBc93Lmf1XZhF2s5jqVQm"}}, "response_body")
	if len(f) != 2 || f[0].KeyEvidence == f[1].KeyEvidence {
		t.Fatal("stronger evidence lost in array")
	}
}
