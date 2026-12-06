package capture

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"ocula/agent/internal/protocol"
	"ocula/agent/internal/reporter"
)

type memorySink struct {
	mu     sync.Mutex
	events []protocol.IngestEvent
	ch     chan protocol.IngestEvent
}

func newMemorySink() *memorySink {
	return &memorySink{ch: make(chan protocol.IngestEvent, 32)}
}

func (m *memorySink) Enqueue(ev protocol.IngestEvent) bool {
	m.mu.Lock()
	m.events = append(m.events, ev)
	m.mu.Unlock()
	select {
	case m.ch <- ev:
	default:
	}
	return true
}

func TestProxyForwardsTransparentlyWhenConsoleIsDown(t *testing.T) {
	upstreamBody := `{"code":0,"customer":{"idCard":"110105199001010010","mobile":"13800138000"}}`
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Upstream-Ok", "yes")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(upstreamBody))
	}))
	defer upstream.Close()

	// Create a reporter pointing to an unreachable closed local server with a tiny queue.
	deadServer := httptest.NewServer(http.NotFoundHandler())
	deadURL := deadServer.URL
	deadServer.Close()

	rep := reporter.New(reporter.Config{
		ServerURL:         deadURL,
		Token:             "ocula_agt_test",
		Mode:              protocol.ModeProxy,
		QueueCapacity:     2,
		BatchSize:         10,
		FlushInterval:     100 * time.Millisecond,
		HeartbeatInterval: 10 * time.Second,
	})
	rep.Start()
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = rep.Close(ctx)
	}()

	proxyHandler, err := NewProxyHandler(ProxyConfig{TargetURL: upstream.URL}, rep)
	if err != nil {
		t.Fatal(err)
	}
	proxySrv := httptest.NewServer(proxyHandler)
	defer proxySrv.Close()

	// Send 5 requests (exceeding queue capacity 2 while console is dead); all must succeed 100%.
	for i := 0; i < 5; i++ {
		resp, err := http.Get(proxySrv.URL + "/api/v1/customers")
		if err != nil {
			t.Fatalf("request %d failed: %v", i, err)
		}
		got, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil {
			t.Fatalf("read response %d: %v", i, err)
		}
		if resp.StatusCode != http.StatusOK || resp.Header.Get("X-Upstream-Ok") != "yes" {
			t.Fatalf("unexpected status/header: %d %q", resp.StatusCode, resp.Header.Get("X-Upstream-Ok"))
		}
		if string(got) != upstreamBody {
			t.Fatalf("proxy altered response body: got %q, want %q", string(got), upstreamBody)
		}
	}
}

func TestProxySkipsBinaryAndSSEAndReportsGzipBatch(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/image":
			w.Header().Set("Content-Type", "image/png")
			_, _ = w.Write([]byte("13800138000_fake_png_bytes"))
		case "/api/v1/events":
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = w.Write([]byte("data: 13800138000\n\n"))
		default:
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"mobile":"13800138000","idCard":"110105199001010010"}`))
		}
	}))
	defer upstream.Close()

	// Capture batches sent to mock Ocula console
	var (
		mu       sync.Mutex
		received []protocol.IngestBatchRequest
		authSeen string
	)
	batchCh := make(chan struct{}, 10)
	console := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/agents/heartbeat" {
			w.WriteHeader(http.StatusOK)
			return
		}
		if r.URL.Path != "/api/v1/ingest/batch" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if r.Header.Get("Content-Encoding") != "gzip" {
			t.Errorf("expected gzip Content-Encoding, got %q", r.Header.Get("Content-Encoding"))
		}
		gr, err := gzip.NewReader(r.Body)
		if err != nil {
			t.Errorf("gunzip batch: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		defer gr.Close()
		raw, err := io.ReadAll(gr)
		if err != nil {
			t.Errorf("read gunzipped batch: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if strings.Contains(string(raw), "13800138000") || strings.Contains(string(raw), "110105199001010010") {
			t.Errorf("plaintext leaked in gzipped batch payload: %s", string(raw))
		}
		var batch protocol.IngestBatchRequest
		if err := json.Unmarshal(raw, &batch); err != nil {
			t.Errorf("unmarshal batch: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		mu.Lock()
		authSeen = r.Header.Get("Authorization")
		received = append(received, batch)
		mu.Unlock()
		batchCh <- struct{}{}
		w.WriteHeader(http.StatusOK)
	}))
	defer console.Close()

	rep := reporter.New(reporter.Config{
		ServerURL:         console.URL,
		Token:             "ocula_agt_demo123",
		Mode:              protocol.ModeProxy,
		BatchSize:         3,
		FlushInterval:     150 * time.Millisecond,
		HeartbeatInterval: 30 * time.Second,
	})
	rep.Start()

	proxyHandler, err := NewProxyHandler(ProxyConfig{TargetURL: upstream.URL}, rep)
	if err != nil {
		t.Fatal(err)
	}
	proxySrv := httptest.NewServer(proxyHandler)
	defer proxySrv.Close()

	for _, p := range []string{"/api/v1/image", "/api/v1/events", "/api/v1/orders/42"} {
		resp, err := http.Get(proxySrv.URL + p)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.ReadAll(resp.Body)
		_ = resp.Body.Close()
	}

	select {
	case <-batchCh:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for gzipped ingest batch")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_ = rep.Close(ctx)

	mu.Lock()
	defer mu.Unlock()
	if authSeen != "Bearer ocula_agt_demo123" {
		t.Errorf("unexpected auth header: %q", authSeen)
	}

	var allEvents []protocol.IngestEvent
	for _, b := range received {
		allEvents = append(allEvents, b.Events...)
	}
	if len(allEvents) < 3 {
		t.Fatalf("expected 3 events, got %d", len(allEvents))
	}
	for _, ev := range allEvents {
		if ev.NormalizedPath == "/api/v1/image" || ev.NormalizedPath == "/api/v1/events" {
			if len(ev.Findings) != 0 || ev.MaskedResponseSnippet != "" {
				t.Errorf("expected binary/SSE body skipped for %s, got findings=%v snippet=%q",
					ev.NormalizedPath, ev.Findings, ev.MaskedResponseSnippet)
			}
		}
		if ev.NormalizedPath == "/api/v1/orders/{id}" {
			if len(ev.Findings) < 2 {
				t.Errorf("expected findings for JSON endpoint, got %+v", ev.Findings)
			}
			if ev.IDTokenSample == nil || !strings.HasPrefix(*ev.IDTokenSample, "id_") {
				t.Errorf("expected idTokenSample for /orders/42, got %v", ev.IDTokenSample)
			}
		}
	}
}

func TestMirrorNginxAndHTTPPair(t *testing.T) {
	sink := newMemorySink()
	mirrorSrv := httptest.NewServer(NewMirrorHandler(MirrorConfig{}, sink))
	defer mirrorSrv.Close()

	// 1. Nginx mirror request -> immediate 204
	req, err := http.NewRequest(http.MethodPost, mirrorSrv.URL+"/api/v1/profile?mobile=13800138000", strings.NewReader(`{"email":"ops@example.com"}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Forwarded-Host", "shop.example.com")
	req.Header.Set("X-Real-IP", "10.2.3.4")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("expected 204 from nginx mirror endpoint, got %d", resp.StatusCode)
	}

	select {
	case ev := <-sink.ch:
		if ev.Host != "shop.example.com" || ev.NormalizedPath != "/api/v1/profile" {
			t.Errorf("unexpected mirror event: host=%q path=%q", ev.Host, ev.NormalizedPath)
		}
		if len(ev.Findings) < 2 {
			t.Errorf("expected query+body findings in mirror event, got %+v", ev.Findings)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for nginx mirror event")
	}

	// 2. OpenResty/APISIX/Envoy /collector/http-pair
	pairBody := map[string]any{
		"host":            "gw.example.com",
		"method":          "GET",
		"path":            "/api/v1/debug/config",
		"statusCode":      200,
		"sourceIp":        "172.16.0.5",
		"requestHeaders":  map[string]string{"Authorization": "Bearer gw_tok_999"},
		"responseHeaders": map[string]string{"Content-Type": "application/json"},
		"responseBody":    `{"accessKeyId":"LTAI5tDemoFakeKey98765432","db_password":"SecretValue!1"}`,
	}
	rawPair, _ := json.Marshal(pairBody)
	pairResp, err := http.Post(mirrorSrv.URL+"/collector/http-pair", "application/json", bytes.NewReader(rawPair))
	if err != nil {
		t.Fatal(err)
	}
	_ = pairResp.Body.Close()
	if pairResp.StatusCode != http.StatusAccepted {
		t.Fatalf("expected 202 from /collector/http-pair, got %d", pairResp.StatusCode)
	}

	select {
	case ev := <-sink.ch:
		if ev.Host != "gw.example.com" || ev.AuthType != protocol.AuthTypeBearer {
			t.Errorf("unexpected http-pair event: host=%q auth=%q", ev.Host, ev.AuthType)
		}
		out, _ := json.Marshal(ev)
		if strings.Contains(string(out), "LTAI5tDemoFakeKey98765432") || strings.Contains(string(out), "SecretValue!1") {
			t.Errorf("plaintext leaked from http-pair event: %s", string(out))
		}
		if len(ev.Findings) < 2 {
			t.Errorf("expected ak+password findings, got %+v", ev.Findings)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for http-pair event")
	}
}
