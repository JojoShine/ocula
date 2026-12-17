package capture

import (
	"ocula/agent/internal/protocol"
	"testing"
	"time"
)

func TestManagedScope(t *testing.T) {
	p := &protocol.ReportingPolicy{Revision: "one", Passive: true, Until: time.Now().Add(time.Minute), Scopes: []protocol.ReportingScope{{Host: "test.example", Path: "/shop", Port: 80}}}
	cfg := StreamConfig{RiskBusinessFields: true, RiskHTTPPackets: true, RawEvidenceHost: "test.example", PassiveHTTPPaths: []string{"/shop"}, Reporting: func() *protocol.ReportingPolicy { return p }}
	req := &parsedHTTPReq{host: "test.example", authority: "test.example", rawPath: "/shop/orders"}
	check := func(port uint16, a, b bool) {
		t.Helper()
		x, y, _, managed := reportingScope(cfg, req, port)
		if !managed || a != x || b != y {
			t.Fatalf("passive=%v packet=%v", x, y)
		}
	}
	check(80, true, false)
	check(81, false, false)
	p.Passive = false
	p.Packets = true
	check(80, false, true)
	req.authority = "other.example"
	check(80, false, false)
	req.authority = req.host
	for _, path := range []string{"/shopper", "/shop/../admin", "/shop/%2e"} {
		req.rawPath = path
		check(80, false, false)
	}
	req.rawPath = "/shop"
	p.Until = time.Now().Add(-time.Second)
	check(80, false, false)
}
