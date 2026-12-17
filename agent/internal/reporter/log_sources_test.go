package reporter

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ocula/agent/internal/protocol"
)

func TestHeartbeatVerifiesSelectedLocalSource(t *testing.T) {
	path := filepath.Join(t.TempDir(), "access.log")
	line := `192.0.2.1 - - [08/Dec/2026:12:00:01 +0800] "GET /search?token=do-not-send HTTP/1.1" 200 30 "-" "client"` + "\n"
	if err := os.WriteFile(path, []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	messages := make(chan []byte, 2)
	hub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/agents/heartbeat" || r.Header.Get("Authorization") != "Bearer test-token" {
			t.Error("unexpected heartbeat request")
		}
		body, _ := io.ReadAll(r.Body)
		messages <- body
		if bytesContainsResult := strings.Contains(string(body), "logSourceResult"); !bytesContainsResult {
			_ = json.NewEncoder(w).Encode(map[string]any{"logSourceProbe": map[string]string{
				"id": "probe-1", "action": "verify", "path": path,
			}})
		} else {
			_, _ = io.WriteString(w, `{"ok":true}`)
		}
	}))
	defer hub.Close()

	reporter := New(Config{ServerURL: hub.URL, Token: "test-token"})
	if err := reporter.SendHeartbeat(context.Background()); err != nil {
		t.Fatal(err)
	}
	first := <-messages
	if !strings.Contains(string(first), `"logSources":true`) {
		t.Fatal("Agent did not advertise local log-source verification")
	}
	select {
	case second := <-messages:
		for _, want := range []string{`"id":"probe-1"`, `"status":"verified"`, `"format":"combined"`} {
			if !strings.Contains(string(second), want) {
				t.Fatalf("verification did not include %s", want)
			}
		}
		if strings.Contains(string(second), "do-not-send") || strings.Contains(string(second), "/search") {
			t.Fatal("verification sent a raw log field")
		}
	default:
		t.Fatal("Agent did not return the result in a follow-up heartbeat")
	}
}

func TestLogDeliveryRejectsSuccessfulHTTPWithoutMatchingReceipt(t *testing.T) {
	batch := protocol.LogBatch{StreamID: "test-source", Sequence: 7}
	for _, reply := range []string{
		`{"ok":true,"accepted":1}`,
		`{"ok":true,"accepted":1,"logBatch":{"streamId":"test-source","sequence":6}}`,
	} {
		hub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, reply)
		}))
		rep := New(Config{ServerURL: hub.URL, Mode: protocol.ModeLogs})
		err := rep.SendLogBatch(context.Background(), batch, []protocol.IngestEvent{{}})
		hub.Close()
		if err == nil || rep.Stats().SentEvents != 0 {
			t.Fatalf("response %q incorrectly confirmed the batch", reply)
		}
	}
}

func TestHeartbeatMultipleCollectionsAndLegacyFallback(t *testing.T) {
	for _, body := range []string{`{"logCollections":[{"path":"/first"},{"path":"/second"}],"logCollection":{"path":"/first"}}`, `{"logCollection":{"path":"/first"}}`, `{"logCollections":[]}`} {
		hub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, body) }))
		count := -1
		r := New(Config{ServerURL: hub.URL, Mode: protocol.ModeLogs, OnLogCollections: func(s []protocol.LogCollection) { count = len(s) }})
		err := r.SendHeartbeat(context.Background())
		hub.Close()
		if err != nil || !r.Stats().SmartLogs || count != strings.Count(strings.Split(body, `],"logCollection"`)[0], `"path"`) {
			t.Fatalf("response %s: %d %v", body, count, err)
		}
	}
}

func TestUnifiedHeartbeatSync(t *testing.T) {
	replies := []string{
		`{"ok":true,"policy":{"host":true,"logs":true,"network":false,"discovery":true},"logCollections":[{"path":"/a"},{"path":"/b"}]}`,
		`{"ok":true,"policy":{"host":false,"logs":false,"network":true,"discovery":false},"logCollections":[{"path":"/a"}],"logSourceProbe":{"action":"discover","id":"x"}}`,
	}
	hub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var message protocol.HeartbeatRequest
		if err := json.NewDecoder(r.Body).Decode(&message); err != nil || message.Mode != "unified" || message.Stats.Modules == nil || !message.Stats.SmartLogs || len(replies) == 0 {
			t.Error("unexpected heartbeat")
			w.WriteHeader(400)
			return
		}
		_, _ = io.WriteString(w, replies[0])
		replies = replies[1:]
	}))
	defer hub.Close()
	var policy protocol.CollectionPolicy
	var files []protocol.LogCollection
	rep := New(Config{ServerURL: hub.URL, Mode: "unified", Modules: func() protocol.ModuleStatus { return protocol.ModuleStatus{Applied: policy} },
		OnPolicy:         func(p protocol.CollectionPolicy) { policy = p },
		OnLogCollections: func(s []protocol.LogCollection) { files = s }})
	if err := rep.SendHeartbeat(context.Background()); err != nil || !policy.Host || len(files) != 2 {
		t.Fatalf("start %v", err)
	}
	if err := rep.SendHeartbeat(context.Background()); err != nil || !policy.Network || len(files) != 0 {
		t.Fatalf("pause %v", err)
	}
}
