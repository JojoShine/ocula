package detector

import (
	"net/http"
	"ocula/agent/internal/protocol"
	"testing"
)

func TestAttackTraceOnlyOnAttack(t *testing.T) {
	ex := HTTPExchange{Host: "shop.example", RawPath: "/orders", Method: "GET", StatusCode: 200, RequestHeaders: http.Header{"User-Agent": {"Example/1.0 token=private-test"}, "Cookie": {"ignore"}, "X-Forwarded-For": {"203.0.113.4", "192.0.2.5"}}}
	if BuildEvent(ex).AttackTrace != nil {
		t.Fatal("ordinary traffic must omit trace")
	}
	ex.AttackTrace = protocol.AttackTrace{PeerIP: "127.0.0.1", TargetIP: "192.0.2.2", TargetPort: 443}
	ex.RawPath = "/../fixture/file"
	ev := BuildEvent(ex)
	if ev.AttackTrace == nil || ev.AttackTrace.UserAgent != "Example/1.0 [masked]" || ev.AttackTrace.XFF != "203.0.113.4,192.0.2.5" || ev.AttackTrace.PeerIP != "127.0.0.1" || ev.AttackRequestID == "" || ev.EphemeralRaw != nil {
		t.Fatal("missing safe trace")
	}
}
