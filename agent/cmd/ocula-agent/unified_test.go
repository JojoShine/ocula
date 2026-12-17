package main

import (
	"context"
	"errors"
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
		if cfg.IncludeEphemeralRaw || cfg.Iface != "lo" || cfg.Ports != "auto" {
			t.Error("unexpected capture scope")
		}
		cfg.OnReady()
		s.Enqueue(protocol.IngestEvent{EphemeralRaw: &protocol.EphemeralRaw{}})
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
		if m.sample() != nil || m.status().NetworkState != "off" || len(sink.events) != n || sink.events[n-1].EphemeralRaw != nil {
			t.Fatal("stop, redaction or restart failed")
		}
	}
	cancel()
	m.apply(p)
	if m.status().Applied.Network {
		t.Fatal("late heartbeat restarted capture")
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
