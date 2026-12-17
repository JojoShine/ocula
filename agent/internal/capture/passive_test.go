package capture

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

func TestPassivePairScopeAndCredentials(t *testing.T) {
	cfg := StreamConfig{RawEvidenceHost: "example.test", PassiveHTTPPaths: []string{"/app"}}
	req := &parsedHTTPReq{host: "example.test:81", authority: "example.test", headers: http.Header{"Authorization": {"private"}, "Cookie": {"private"}}, rawQuery: "page=1&token=private", body: `{"payload":{"password":"private","page":2,"session":{"title":"private"}}}`}
	for _, p := range []string{"/application", "/app/../other", "/APP", "/app/%2e"} {
		req.rawPath = p
		if passiveScope(cfg, req) {
			t.Fatal(p)
		}
	}
	req.rawPath = "/app/items"
	if !passiveScope(cfg, req) {
		t.Fatal("missing scope")
	}
	req.authority = "other.test"
	if passiveScope(cfg, req) {
		t.Fatal("spoofed forwarded host")
	}
	pair := passivePair(req, http.Header{"Set-Cookie": {"private"}}, `{"data":[{"success":true,"accessToken":"private"}]}`)
	b, err := json.Marshal(pair)
	if err != nil || strings.Contains(string(b), "private") || !strings.Contains(string(b), `"data":[{"success":true}]`) || !strings.Contains(string(b), `"page":2`) {
		t.Fatal("unexpected projection")
	}
}
