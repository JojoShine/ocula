package reporter

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"ocula/agent/internal/protocol"
	"strings"
	"testing"
)

func TestBusinessDeliveryOnlyOnConfirmedRisk(t *testing.T) {
	var received string
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		if r.URL.Path != "/api/v1/ingest/batch" || r.Header.Get("Authorization") != "Bearer test" {
			t.Error("wrong destination")
		}
		received = string(b)
		json.NewEncoder(w).Encode(map[string]int{"stored": 1})
	}))
	defer server.Close()
	r := New(Config{ServerURL: server.URL, Mode: "unified", Token: "test", HTTPClient: server.Client()})
	events := []protocol.IngestEvent{{Business: &protocol.BusinessSnapshot{Request: map[string]any{"page": 2}}, HasBusiness: true}, {Business: &protocol.BusinessSnapshot{Response: map[string]any{"total": 72}}, HasBusiness: true}}
	run := func(reply string) error {
		return r.sendBusiness(context.Background(), strings.NewReader(reply), events)
	}
	if run(`{"ok":true,"accepted":2}`) != nil || received != "" {
		t.Fatal("unrequested fields")
	}
	if run(`{"ok":true,"accepted":2,"business":[{"id":"abc","index":3}]}`) == nil || received != "" {
		t.Fatal("invalid receipt")
	}
	if run(`{"ok":true,"accepted":2,"business":[{"id":"abc","index":1}]}`) != nil || !strings.Contains(received, `"total":72`) || strings.Contains(received, "page") {
		t.Fatal("incorrect business attachment")
	}
}

func TestPacketDeliveredOnlyForExplicitReceipt(t *testing.T) {
	var received string
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		received = string(b)
		json.NewEncoder(w).Encode(map[string]int{"stored": 1})
	}))
	defer server.Close()
	sender := New(Config{ServerURL: server.URL, Mode: "unified", Token: "test", HTTPClient: server.Client()})
	events := []protocol.IngestEvent{{HasPacket: true, Packet: &protocol.RiskPacket{RequestBody: `{"item":"fixture123"}`}}}
	for _, reply := range []string{`{"ok":true,"accepted":1}`, `{"ok":true,"accepted":1,"business":[{"id":"risk","index":0}]}`} {
		_ = sender.sendBusiness(context.Background(), strings.NewReader(reply), events)
		if received != "" {
			t.Fatal("packet sent without explicit receipt")
		}
	}
	if err := sender.sendBusiness(context.Background(), strings.NewReader(`{"ok":true,"accepted":1,"business":[{"id":"risk","index":0,"packet":true}]}`), events); err != nil || !strings.Contains(received, "fixture123") {
		t.Fatal("missing delivery", err)
	}
}
