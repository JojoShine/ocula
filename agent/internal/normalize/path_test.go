package normalize

import (
	"strings"
	"testing"
)

func TestNormalizePath(t *testing.T) {
	cases := []struct {
		raw  string
		want string
	}{
		{"", "/"},
		{"/", "/"},
		{"/api/v1/customers", "/api/v1/customers"},
		{"/api/v1/orders/10001", "/api/v1/orders/{id}"},
		{"/api/v1/orders/7239481723948172394/items/42", "/api/v1/orders/{id}/items/{id}"},
		{"/api/v1/users/550e8400-e29b-41d4-a716-446655440000/profile", "/api/v1/users/{uuid}/profile"},
		{"/api/v1/docs/abcdef0123456789abcdef01", "/api/v1/docs/{id}"},
		{"/api/v1/tokens/AbCdEfGhIjKlMnOpQrSt123456/verify", "/api/v1/tokens/{id}/verify"},
		{"https://api.example.com/api/v1/orders/98765?mobile=13800138000#top", "/api/v1/orders/{id}"},
		{"api/v1/probe/12?foo=bar", "/api/v1/probe/{id}"},
	}

	for _, tc := range cases {
		got := NormalizePath(tc.raw)
		if got != tc.want {
			t.Errorf("NormalizePath(%q) = %q, want %q", tc.raw, got, tc.want)
		}
	}
}

func TestExtractPathIDTokenSample(t *testing.T) {
	if tok := ExtractPathIDTokenSample("/api/v1/customers"); tok != nil {
		t.Fatalf("expected nil token for static path, got %q", *tok)
	}

	tok1 := ExtractPathIDTokenSample("/api/v1/orders/10001", "salt-a")
	tok2 := ExtractPathIDTokenSample("/api/v1/orders/10002", "salt-a")
	tok1Repeat := ExtractPathIDTokenSample("/api/v1/orders/10001", "salt-a")
	tok1DiffSalt := ExtractPathIDTokenSample("/api/v1/orders/10001", "salt-b")

	if tok1 == nil || tok2 == nil || tok1Repeat == nil || tok1DiffSalt == nil {
		t.Fatal("expected non-nil ID token samples")
	}
	if !strings.HasPrefix(*tok1, "id_") || len(*tok1) != 19 {
		t.Errorf("unexpected token format: %q", *tok1)
	}
	if strings.Contains(*tok1, "10001") {
		t.Errorf("token must not contain raw ID: %q", *tok1)
	}
	if *tok1 == *tok2 {
		t.Errorf("distinct IDs must produce distinct tokens: %q vs %q", *tok1, *tok2)
	}
	if *tok1 != *tok1Repeat {
		t.Errorf("same ID and salt must be deterministic: %q vs %q", *tok1, *tok1Repeat)
	}
	if *tok1 == *tok1DiffSalt {
		t.Errorf("different salts must produce different tokens: %q vs %q", *tok1, *tok1DiffSalt)
	}
}
