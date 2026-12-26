package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"runtime"
	"testing"
	"time"

	"ocula/agent/internal/capture"
	"ocula/agent/internal/protocol"
)

type testSink struct{ events []protocol.IngestEvent }

func (s *testSink) Enqueue(event protocol.IngestEvent) bool {
	s.events = append(s.events, event)
	return true
}

func TestUnifiedModules(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	m := newModuleManager(ctx, defaultConfig(), log.New(io.Discard, "", 0))
	defer m.shutdown()
	sink := &testSink{}
	m.sink = sink
	started := make(chan struct{}, 2)
	m.run = func(ctx context.Context, cfg capture.SniffConfig, s capture.EventSink) error {
		if !cfg.IncludeEphemeralRaw || cfg.Iface != "lo" || cfg.Ports != "auto" {
			t.Error("unexpected capture scope")
		}
		cfg.OnReady()
		s.Enqueue(protocol.IngestEvent{EphemeralRaw: &protocol.EphemeralRaw{RequestLine: "POST /login HTTP/1.1"}})
		started <- struct{}{}
		<-ctx.Done()
		return ctx.Err()
	}
	if m.sample() != nil || m.status().NetworkState != "off" {
		t.Fatal("started before receiving policy")
	}
	p := protocol.CollectionPolicy{Host: true, Discovery: true, Logs: true}
	m.apply(p)
	if runtime.GOOS == "linux" && m.sample() == nil {
		t.Fatal("missing host sample")
	}
	p.Network = true
	for n := 1; n <= 2; n++ {
		m.apply(p)
		m.apply(p)
		select {
		case <-started:
		case <-time.After(time.Second):
			t.Fatal("capture not started")
		}
		if m.status().NetworkState != "running" {
			t.Fatal(m.status())
		}
		m.apply(protocol.CollectionPolicy{Logs: true})
		if m.sample() != nil || m.status().NetworkState != "off" || len(sink.events) != n || sink.events[n-1].EphemeralRaw == nil {
			t.Fatal("stop, raw forwarding or restart failed")
		}
	}
	cancel()
	m.apply(p)
	if m.status().Applied.Network {
		t.Fatal("late heartbeat restarted capture")
	}
}

func TestUnifiedModulesRespectsDisabledEphemeralRaw(t *testing.T) {
	cfg := defaultConfig()
	cfg.IncludeEphemeralRaw = false
	cfg.Server = "https://console.example.test"
	cfg.Token = "tok"
	cfg.RiskBusinessFields = true
	cfg.PassiveHTTPHost = "passive.example.test"
	cfg.PassiveHTTPPaths = []string{"/shop"}
	m := newModuleManager(context.Background(), cfg, log.New(io.Discard, "", 0))
	defer m.shutdown()
	sink := &testSink{}
	m.sink = sink
	started := make(chan struct{}, 1)
	m.run = func(ctx context.Context, opts capture.SniffConfig, s capture.EventSink) error {
		if opts.IncludeEphemeralRaw || opts.RawEvidenceHost != "" || opts.PassiveHTTPHost != "passive.example.test" {
			t.Errorf("unexpected opts: includeRaw=%v rawHost=%q passiveHost=%q", opts.IncludeEphemeralRaw, opts.RawEvidenceHost, opts.PassiveHTTPHost)
		}
		opts.OnReady()
		s.Enqueue(protocol.IngestEvent{EphemeralRaw: &protocol.EphemeralRaw{RequestLine: "GET /x HTTP/1.1"}})
		started <- struct{}{}
		<-ctx.Done()
		return ctx.Err()
	}
	m.apply(protocol.CollectionPolicy{Network: true})
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("capture not started")
	}
	m.shutdown()
	if len(sink.events) != 1 || sink.events[0].EphemeralRaw != nil {
		t.Fatalf("expected EphemeralRaw stripped when disabled, got %+v", sink.events)
	}
}

func TestNetworkFailureDoesNotStopLogs(t *testing.T) {
	m := newModuleManager(context.Background(), defaultConfig(), log.New(io.Discard, "", 0))
	defer m.shutdown()
	m.run = func(context.Context, capture.SniffConfig, capture.EventSink) error { return errors.New("unavailable") }
	m.apply(protocol.CollectionPolicy{Network: true, Logs: true})
	until := time.Now().Add(time.Second)
	for m.status().NetworkState != "error" && time.Now().Before(until) {
		time.Sleep(time.Millisecond)
	}
	if s := m.status(); s.NetworkState != "error" || !s.Applied.Logs {
		t.Fatal(s)
	}
}

func TestPortManagement(t *testing.T) {
	cfg := defaultConfig()
	cfg.Server = "https://console.example.test"
	cfg.Ports = "3188,5002"
	m := newModuleManager(context.Background(), cfg, log.New(io.Discard, "", 0))
	defer m.shutdown()
	m.discover = func() ([]uint16, error) { return []uint16{3188, 6002}, nil }
	started := make(chan struct{}, 1)
	m.run = func(ctx context.Context, opts capture.SniffConfig, _ capture.EventSink) error {
		opts.BindPorts(capture.NewHTTPStreamReassembler(capture.StreamConfig{}, nil))
		opts.OnReady()
		started <- struct{}{}
		<-ctx.Done()
		return ctx.Err()
	}
	p := protocol.CollectionPolicy{Network: true, Discovery: true}
	m.apply(p)
	<-started
	check := func(want string) {
		inv := m.status().PortInventory
		if inv == nil || fmt.Sprint(inv.Active) != want {
			t.Fatalf("inventory %+v want %s", inv, want)
		}
	}
	check("[3188 5002]")
	p.PortRules = &protocol.PortRules{3188: false, 6002: true}
	m.apply(p)
	check("[5002 6002]")
	p.PortRules = &protocol.PortRules{3188: false, 5002: false}
	m.apply(p)
	check("[]")
	if len(started) != 0 {
		t.Fatal("unexpected restart")
	}
	m.shutdown()
	if m.status().PortInventory != nil {
		t.Fatal("inventory survived shutdown")
	}
	m.cfg.Ports = "auto"
	m.apply(p)
	<-started
	check("[6002]")
}

func TestSecurityRequiresHostAndHTTPS(t *testing.T) {
	for _, test := range []struct {
		server  string
		host    bool
		enabled bool
	}{
		{"http://localhost", true, false}, {"https://localhost", false, false}, {"https://localhost", true, runtime.GOOS == "linux"},
	} {
		cfg := defaultConfig()
		cfg.Server = test.server
		m := newModuleManager(context.Background(), cfg, log.New(io.Discard, "", 0))
		m.apply(protocol.CollectionPolicy{Host: test.host, Security: true, NginxErrors: true, DockerLogs: true})
		if m.status().Applied.NginxErrors != test.enabled || m.status().Applied.DockerLogs != test.enabled || (m.serviceLogs != nil) != test.enabled || m.status().Applied.Security != test.enabled || (m.security != nil) != test.enabled {
			t.Fatal("security policy gate")
		}
		m.apply(protocol.CollectionPolicy{Host: test.host})
		if m.security != nil || m.serviceLogs != nil {
			t.Fatal("collector still enabled")
		}
		m.shutdown()
	}
}
