package main

import (
	"context"
	"log"
	"net"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"ocula/agent/internal/capture"
	"ocula/agent/internal/hostmetrics"
	"ocula/agent/internal/protocol"
)

// The heartbeat owns configuration changes. Capture can fail or stop independently
// without interrupting log receipts, discovery or host monitoring.
type moduleManager struct {
	flows     capture.FlowMeter
	ctx       context.Context
	cfg       AgentConfig
	logger    *log.Logger
	sink      capture.EventSink
	reporting atomic.Pointer[protocol.ReportingPolicy]
	mu        sync.Mutex
	applied   protocol.CollectionPolicy
	host      func() *hostmetrics.Snapshot
	cancel    context.CancelFunc
	done      chan struct{}
	state     atomic.Value
	captured  atomic.Int64
	run       func(context.Context, capture.SniffConfig, capture.EventSink) error
}

func newModuleManager(ctx context.Context, cfg AgentConfig, logger *log.Logger) *moduleManager {
	m := &moduleManager{ctx: ctx, cfg: cfg, logger: logger, run: capture.RunSniff}
	m.state.Store("off")
	return m
}

func (m *moduleManager) Enqueue(event protocol.IngestEvent) bool {
	event.EphemeralRaw = nil
	if !m.sink.Enqueue(event) {
		return false
	}
	m.captured.Add(1)
	return true
}

func (m *moduleManager) status() protocol.ModuleStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	return protocol.ModuleStatus{Applied: m.applied, NetworkState: m.state.Load().(string), Captured: m.captured.Load(), Interface: m.cfg.Iface, Ports: m.cfg.Ports}
}

func (m *moduleManager) sample() *hostmetrics.Snapshot {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.host == nil {
		return nil
	}
	return m.host()
}

func (m *moduleManager) shutdown() {
	m.apply(protocol.CollectionPolicy{})
}

func (m *moduleManager) apply(p protocol.CollectionPolicy) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.ctx.Err() != nil {
		p = protocol.CollectionPolicy{}
	}
	if p.Host != m.applied.Host {
		m.host = nil
		if p.Host {
			c := m.cfg.HostMetrics
			if c == nil {
				iface := strings.TrimSpace(strings.Split(m.cfg.Iface, ",")[0])
				if strings.EqualFold(iface, "all") || strings.EqualFold(iface, "any") {
					iface = ""
					devices, err := net.Interfaces()
					if err != nil {
						m.logger.Printf("host network metrics unavailable: %v", err)
					}
					for _, d := range devices {
						if d.Flags&net.FlagUp != 0 && d.Flags&net.FlagLoopback == 0 {
							iface = d.Name
							break
						}
					}
				}
				c = &hostmetrics.Config{Interface: iface}
			}
			m.host = hostmetrics.New(c)
		}
	}
	m.applied = p
	if !p.Network {
		if m.cancel != nil {
			m.cancel()
			<-m.done
			m.cancel = nil
		}
		m.state.Store("off")
		return
	}
	if m.cancel != nil {
		return
	}
	ctx, cancel := context.WithCancel(m.ctx)
	m.cancel = cancel
	m.done = make(chan struct{})
	m.state.Store("starting")
	go func() {
		defer close(m.done)
		base := ""
		if u, err := url.Parse(m.cfg.Server); err == nil {
			base = strings.TrimRight(u.Path, "/")
		}
		opts := capture.SniffConfig{Flows: &m.flows, Reporting: m.reporting.Load, RiskBusinessFields: m.cfg.RiskBusinessFields && strings.HasPrefix(m.cfg.Server, "https://"), Iface: m.cfg.Iface, Ports: m.cfg.Ports, OculaBasePath: base, MaxInspectBytes: m.cfg.MaxInspectBytes, Salt: m.cfg.Salt, Logger: m.logger, OnReady: func() { m.state.Store("running") }}
		if opts.RiskBusinessFields && m.cfg.Token != "" && !m.cfg.DryRun && m.cfg.PassiveHTTPHost != "" {
			opts.RiskHTTPPackets = m.cfg.RiskHTTPPackets
			opts.RawEvidenceHost = m.cfg.PassiveHTTPHost
			opts.PassiveHTTPPaths = m.cfg.PassiveHTTPPaths
		}
		for ctx.Err() == nil {
			err := m.run(ctx, opts, m)
			if ctx.Err() != nil {
				return
			}
			m.state.Store("error")
			m.logger.Printf("network collection stopped, retry in 30s: %v", err)
			select {
			case <-ctx.Done():
				return
			case <-time.After(30 * time.Second):
			}
		}
	}()
}
