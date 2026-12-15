package detector

import (
	"slices"
	"testing"

	"ocula/agent/internal/protocol"
)

func TestPasswordPolicyInReviewedResponses(t *testing.T) {
	const path = "/api/system/system-config"
	for _, test := range []struct {
		name, method, host, body string
		status                   int
		wantPolicy               bool
	}{
		{"known PUT enum", "PUT", "tbtparent.me", `{"data":{"password_policy":"standard","client_secret":"fixture-secret"}}`, 200, false},
		{"known GET enum", "GET", "tbtparent.me", `{"data":{"password_policy":"strict","client_secret":"fixture-secret"}}`, 200, false},
		{"unexpected value", "PUT", "tbtparent.me", `{"data":{"password_policy":"unexpected","client_secret":"fixture-secret"}}`, 200, true},
		{"different port", "PUT", "tbtparent.me:6002", `{"data":{"password_policy":"standard","client_secret":"fixture-secret"}}`, 200, true},
		{"different response", "PUT", "tbtparent.me", `{"data":{"password_policy":"standard","client_secret":"fixture-secret"}}`, 400, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			event := BuildEvent(HTTPExchange{Method: test.method, Host: test.host, RawPath: path, StatusCode: test.status, ResponseBody: test.body})
			if slices.ContainsFunc(event.Findings, func(f protocol.IngestFinding) bool { return f.JSONPath == "$.data.password_policy" }) != test.wantPolicy {
				t.Fatalf("unexpected password policy classification")
			}
			if !slices.ContainsFunc(event.Findings, func(f protocol.IngestFinding) bool {
				return f.JSONPath == "$.data.client_secret" && f.DataType == protocol.DataTypeSecretKey
			}) {
				t.Fatalf("missing independent secret finding")
			}
		})
	}
}
