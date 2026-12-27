package main

import (
	"context"
	"log"
	"net"
	"net/url"
	"os"
	"slices"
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
	evidence    hostmetrics.LogBuffer
	discover    func() ([]uint16, error)
	portMu      sync.Mutex
	inventory   *protocol.PortInventory
	stream      *capture.HTTPStreamReassembler
	flows       capture.FlowMeter
	ctx         context.Context
	cfg         AgentConfig
	logger      *log.Logger
	sink        capture.EventSink
	reporting   atomic.Pointer[protocol.ReportingPolicy]
	mu          sync.Mutex
	applied     protocol.CollectionPolicy
	host        func() *hostmetrics.Snapshot
	landing     func() *hostmetrics.LandingSnapshot
	intel       func() *hostmetrics.IntelSnapshot
	stopIntel   context.CancelFunc
	security    func() (map[string]int, []hostmetrics.SSHSource)
	serviceLogs func() *hostmetrics.ServiceLogs
	software    func() *hostmetrics.SoftwareAudit
	cancel      context.CancelFunc
	done        chan struct{}
	state       atomic.Value
	captured    atomic.Int64
	run         func(context.Context, capture.SniffConfig, capture.EventSink) error
}

func newModuleManager(ctx context.Context, cfg AgentConfig, logger *log.Logger) *moduleManager {
	m := &moduleManager{ctx: ctx, cfg: cfg, logger: logger, discover: capture.DiscoverLocalHTTPPorts, run: capture.RunSniff}
	m.state.Store("off")
	return m
}

func (m *moduleManager) Enqueue(event protocol.IngestEvent) bool {
	if !m.cfg.IncludeEphemeralRaw {
		event.EphemeralRaw = nil
	}
	if !m.sink.Enqueue(event) {
		return false
	}
	m.captured.Add(1)
	return true
}

func (m *moduleManager) status() protocol.ModuleStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	inventory := m.inventory
	if !strings.HasPrefix(m.cfg.Server, "https://") {
		inventory = nil
	}
	return protocol.ModuleStatus{Applied: m.applied, PortInventory: inventory, NetworkState: m.state.Load().(string), Captured: m.captured.Load(), Interface: m.cfg.Iface, Ports: m.cfg.Ports}
}

func (m *moduleManager) sample() *hostmetrics.Snapshot {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.host == nil {
		return nil
	}
	snap := m.host()
	if m.serviceLogs != nil {
		snap.ServiceLogs = m.serviceLogs()
	}
	if m.security != nil {
		snap.Security, snap.SSHSources = m.security()
		if m.intel != nil {
			snap.Intel = m.intel()
			if m.landing != nil {
				snap.Landing = m.landing()
			}
		}
	}
	snap.Evidence = m.evidence.Snapshot(time.Now())
	return snap
}

func (m *moduleManager) softwareAudit() *hostmetrics.SoftwareAudit {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.software == nil {
		return nil
	}
	return m.software()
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
		m.software = nil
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
			m.software = hostmetrics.NewSoftwareAuditor(0)
		}
	}
	if !p.Host || !strings.HasPrefix(m.cfg.Server, "https://") {
		p.Security = false
		p.NginxErrors, p.DockerLogs = false, false
	}
	if p.NginxErrors != m.applied.NginxErrors || p.DockerLogs != m.applied.DockerLogs || p.Security != m.applied.Security {
		if m.evidence != nil {
			clear(m.evidence)
		}
		if p.Host && os.Getenv("OCULA_LOG_EVIDENCE") == "1" && m.evidence == nil {
			m.evidence = hostmetrics.LogBuffer{}
		}
	}
	if p.NginxErrors != m.applied.NginxErrors || p.DockerLogs != m.applied.DockerLogs {
		m.serviceLogs = nil
		if p.NginxErrors || p.DockerLogs {
			m.serviceLogs = hostmetrics.NewServiceLogs(p.NginxErrors, p.DockerLogs, m.evidence)
			if m.serviceLogs == nil {
				p.NginxErrors, p.DockerLogs = false, false
			}
		}
	}
	if p.Security != m.applied.Security {
		m.security = nil
		if m.stopIntel != nil {
			m.stopIntel()
			m.intel = nil
			m.landing = nil
			m.stopIntel = nil
		}
		if p.Security {
			m.security = hostmetrics.NewSecurity(m.evidence)
			p.Security = m.security != nil
			if p.Security && os.Getenv("OCULA_EXECUTABLE_INTEL") == "1" {
				ctx, cancel := context.WithCancel(m.ctx)
				m.stopIntel = cancel
				m.intel = hostmetrics.NewIntel(ctx)
				m.landing = hostmetrics.NewLanding(ctx, os.Getenv("OCULA_LANDING_DIRS"))
			}
		}
	}
	if p.Network {
		m.refreshPorts(p)
	}
	p.PortRules = nil
	m.applied = p
	if !p.Network {
		if m.cancel != nil {
			m.cancel()
			<-m.done
			m.cancel = nil
		}
		m.inventory = nil
		m.stream = nil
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
		opts := capture.SniffConfig{BindPorts: m.bindPorts, Flows: &m.flows, Reporting: m.reporting.Load, RiskBusinessFields: m.cfg.RiskBusinessFields && strings.HasPrefix(m.cfg.Server, "https://"), Iface: m.cfg.Iface, Ports: m.cfg.Ports, OculaBasePath: base, MaxInspectBytes: m.cfg.MaxInspectBytes, Salt: m.cfg.Salt, IncludeEphemeralRaw: m.cfg.IncludeEphemeralRaw, RawEvidenceHost: m.cfg.RawEvidenceHost, Logger: m.logger, OnReady: func() { m.state.Store("running") }}
		if opts.RiskBusinessFields && m.cfg.Token != "" && !m.cfg.DryRun && m.cfg.PassiveHTTPHost != "" {
			opts.RiskHTTPPackets = m.cfg.RiskHTTPPackets
			opts.PassiveHTTPHost = m.cfg.PassiveHTTPHost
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

// The initial socket open and a heartbeat can race. Bind the current list
// before the first packet, then change the filter without restarting capture.
func (m *moduleManager) bindPorts(stream *capture.HTTPStreamReassembler) {
	m.portMu.Lock()
	defer m.portMu.Unlock()
	m.stream = stream
	stream.SetPorts(m.inventory.Active)
}

func (m *moduleManager) refreshPorts(p protocol.CollectionPolicy) {
	auto, base, err := capture.ParsePortsFlag(m.cfg.Ports)
	if err != nil {
		return // RunSniff reports invalid local configuration.
	}
	candidates := []uint16{}
	if auto || p.Discovery {
		found, err := m.discover()
		if err == nil {
			candidates = append(candidates, found...)
		} else if m.inventory != nil {
			candidates = m.inventory.Candidates
		}
	}
	if auto {
		base = candidates
	}
	selected := make(map[uint16]bool, len(base))
	for _, port := range base {
		selected[port] = true
	}
	if p.PortRules != nil && strings.HasPrefix(m.cfg.Server, "https://") {
		for port, enabled := range *p.PortRules {
			if !enabled || selected[port] || slices.Contains(candidates, port) {
				selected[port] = enabled
			}
		}
	}
	active := make([]uint16, 0, len(selected))
	for port, on := range selected {
		if on {
			active = append(active, port)
		}
	}
	slices.Sort(active)
	m.portMu.Lock()
	defer m.portMu.Unlock()
	if m.stream != nil && !slices.Equal(active, m.inventory.Active) {
		m.stream.SetPorts(active)
	}
	m.inventory = &protocol.PortInventory{Auto: auto, Candidates: candidates, Active: active}
}
