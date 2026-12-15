package reporter

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"ocula/agent/internal/hostmetrics"
	"ocula/agent/internal/protocol"
)

func TestOptionalHostHeartbeat(t *testing.T) {
	received := make(chan protocol.HeartbeatRequest, 2)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var h protocol.HeartbeatRequest
		if err := json.NewDecoder(r.Body).Decode(&h); err != nil {
			t.Error(err)
		}
		received <- h
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer server.Close()
	cfg := Config{ServerURL: server.URL, HostSample: hostmetrics.New(nil)}
	for i := 0; i < 2; i++ {
		if err := New(cfg).SendHeartbeat(context.Background()); err != nil {
			t.Fatal(err)
		}
		stats := (<-received).Stats
		if !stats.LogSources || i == 0 && stats.Host != nil || i == 1 && (stats.Host == nil || stats.Host.Values["cpuPct"] != 12) {
			t.Fatalf("heartbeat %d: %+v", i, stats)
		}
		cfg.HostSample = func() *hostmetrics.Snapshot { return &hostmetrics.Snapshot{Values: map[string]float64{"cpuPct": 12}} }
	}
}
