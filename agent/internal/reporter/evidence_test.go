package reporter

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"ocula/agent/internal/hostmetrics"
	"ocula/agent/internal/protocol"
	"strings"
	"testing"
)

func TestEvidenceRequiresOptInTLSAndHost(t *testing.T) {
	for _, tc := range []struct{ tls, enabled, host bool }{{false, true, true}, {true, false, true}, {true, true, false}, {true, true, true}} {
		calls := 0
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/api/v1/agents/heartbeat" {
				var h protocol.HeartbeatRequest
				json.NewDecoder(r.Body).Decode(&h)
				if h.Stats.LogEvidence != (tc.enabled && tc.tls) {
					t.Error("wrong capability")
				}
				json.NewEncoder(w).Encode(map[string]any{"ok": true, "policy": protocol.CollectionPolicy{Host: tc.host}, "logEvidence": map[string]string{"id": "00000000-0000-4000-b000-000000000000", "metric": "nginxTimeout"}})
				return
			}
			if r.URL.Path != "/api/v1/agents/log-evidence" || r.Header.Get("Authorization") != "Bearer test" {
				t.Error("invalid callback")
			}
			var resp struct {
				Items json.RawMessage `json:"items"`
			}
			if json.NewDecoder(r.Body).Decode(&resp) != nil || string(resp.Items) != "null" {
				t.Error("returned data from disabled source")
			}
			calls++
		}))
		if tc.tls {
			srv.StartTLS()
		} else {
			srv.Start()
		}
		t.Setenv("OCULA_LOG_EVIDENCE", "0")
		if tc.enabled {
			t.Setenv("OCULA_LOG_EVIDENCE", "1")
		}
		err := New(Config{ServerURL: srv.URL, Token: "test", HTTPClient: srv.Client(), Mode: protocol.ModeUnified}).SendHeartbeat(context.Background())
		srv.Close()
		if err != nil || (calls == 1) != (tc.enabled && tc.tls && tc.host) {
			t.Fatalf("callback %d: %v", calls, err)
		}
	}
}

func TestCaptureRequiresActiveAlertAndRetriesOnce(t *testing.T) {
	t.Setenv("OCULA_LOG_EVIDENCE", "1")
	attempts := 0
	enabled := false
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		if r.URL.Path == "/api/v1/agents/heartbeat" {
			if strings.Contains(string(b), "PRIVATE") {
				t.Error("exposed log in heartbeat")
			}
			json.NewEncoder(w).Encode(map[string]any{"ok": true, "policy": protocol.CollectionPolicy{Host: true, NginxErrors: enabled}, "captureAlerts": []map[string]string{{"id": "alert", "metric": "nginxBroken"}}})
			return
		}
		if !enabled || r.Header.Get("Authorization") != "Bearer test" || !strings.Contains(string(b), "PRIVATE") {
			t.Error("wrong scope")
		}
		attempts++
		if attempts == 1 {
			w.WriteHeader(503)
		}
	}))
	defer srv.Close()
	r := New(Config{ServerURL: srv.URL, Token: "test", Mode: protocol.ModeUnified, HTTPClient: srv.Client(), HostSample: func() *hostmetrics.Snapshot {
		return &hostmetrics.Snapshot{Evidence: map[string]hostmetrics.Capture{"nginxBroken": {First: hostmetrics.Evidence{Lines: []string{"PRIVATE"}}, Counts: []hostmetrics.HitCount{{At: 1, Hits: 3}}}}}
	}})
	for i := 0; i < 4; i++ {
		if err := r.SendHeartbeat(context.Background()); err != nil {
			t.Fatal(err)
		}
		enabled = true
	}
	if attempts != 2 {
		t.Fatal(attempts)
	}
}
