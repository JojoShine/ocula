package reporter

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"ocula/agent/internal/protocol"
	"sync/atomic"
	"testing"
)

func TestReportingRevocation(t *testing.T) {
	var current atomic.Pointer[protocol.ReportingPolicy]
	r := New(Config{Reporting: &current, ServerURL: "https://test.example", Token: "test", Mode: protocol.ModeUnified})
	e := []protocol.IngestEvent{{ReportingRevision: "one", PassiveHTTP: &protocol.PassiveHTTP{}}}
	r.applyReporting(&protocol.ReportingPolicy{Revision: "one", Passive: true}, true)
	if r.authorizedEvents(e)[0].PassiveHTTP == nil {
		t.Fatal("missing authorized pair")
	}
	r.applyReporting(&protocol.ReportingPolicy{Revision: "two", Passive: true}, true)
	if r.authorizedEvents(e)[0].PassiveHTTP != nil {
		t.Fatal("stale retry")
	}
	r.cfg.ServerURL = "http://test.example"
	r.applyReporting(&protocol.ReportingPolicy{Revision: "one", Passive: true}, true)
	if r.authorizedEvents(e)[0].PassiveHTTP != nil || r.reportingStats().HTTPS {
		t.Fatal("insecure transport")
	}
}

func TestReportingHeartbeatAndAcknowledgements(t *testing.T) {
	var current atomic.Pointer[protocol.ReportingPolicy]
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		switch req.URL.Path {
		case "/api/v1/agents/heartbeat":
			io.WriteString(w, `{"policy":{"network":true},"reporting":{"revision":"enabled","passive":true,"packets":true,"scopes":[{"host":"demo.test","path":"/shop"}]}}`)
		case "/api/v1/ingest/batch":
			if req.Header.Get("Content-Encoding") == "gzip" {
				io.WriteString(w, `{"ok":true,"accepted":1,"passiveAccepted":1,"business":[{"id":"fact","index":0,"packet":true}]}`)
			} else {
				io.WriteString(w, `{"stored":1}`)
			}
		default:
			t.Error("unexpected endpoint")
		}
	}))
	defer s.Close()
	r := New(Config{Reporting: &current, ServerURL: s.URL, HTTPClient: s.Client(), Token: "test", Mode: protocol.ModeUnified})
	ctx := context.Background()
	if err := r.SendHeartbeat(ctx); err != nil {
		t.Fatal(err)
	}
	if p := current.Load(); p == nil || len(p.Scopes) != 1 || p.Scopes[0].Path != "/shop" {
		t.Fatal("missing policy")
	}
	events := []protocol.IngestEvent{{ReportingRevision: "enabled", PassiveHTTP: &protocol.PassiveHTTP{}, Packet: &protocol.RiskPacket{}, HasPacket: true}}
	if err := r.sendBatch(ctx, nil, events); err != nil {
		t.Fatal(err)
	}
	stats := r.Stats().Reporting
	if stats == nil || stats.Passive != 1 || stats.Packets != 1 || stats.LastPassive == 0 || stats.LastPacket == 0 || stats.Errors != 0 {
		t.Fatalf("missing acknowledgements: %+v", stats)
	}
}

func TestProxyPacketRevocationBeforeRetry(t *testing.T) {
	var current atomic.Pointer[protocol.ReportingPolicy]
	r := New(Config{Reporting: &current, ServerURL: "https://test.example", Token: "test", Mode: protocol.ModeUnified})
	e := []protocol.IngestEvent{{ReportingRevision: "one", PacketRouteID: "a", CapturePort: 6002, HasPacket: true, Packet: &protocol.RiskPacket{}, PasswordCheck: "short", SampleReady: true}}
	r.applyReporting(&protocol.ReportingPolicy{Revision: "one", Packets: true, ProxyScopes: []protocol.ProxyScope{{ID: "a"}}}, true)
	if !r.authorizedEvents(e)[0].HasPacket {
		t.Fatal("missing approved route")
	}
	r.applyReporting(&protocol.ReportingPolicy{Revision: "one", Packets: true, ProxyScopes: []protocol.ProxyScope{{ID: "b"}}}, true)
	got := r.authorizedEvents(e)[0]
	if got.CapturePort != 6002 || got.PacketRouteID != "" || got.HasPacket || got.Packet != nil || got.PasswordCheck != "" || got.SampleReady {
		t.Fatal("route revocation did not reduce retry to metadata")
	}
}
