package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"log"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"ocula/agent/collector"
)

type captureConfig struct {
	Adapter string   `json:"adapter"`
	Ports   []uint16 `json:"ports"`
}

var adapterID = regexp.MustCompile(`(?i)^\{[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}$`)

func (c captureConfig) valid() bool {
	if !adapterID.MatchString(c.Adapter) || len(c.Ports) == 0 || len(c.Ports) > 64 {
		return false
	}
	seen := map[uint16]bool{}
	for _, p := range c.Ports {
		if p == 0 || seen[p] {
			return false
		}
		seen[p] = true
	}
	return true
}

type networkModule struct {
	cfg    captureConfig
	stream collector.StreamConfig
	run    func(context.Context, string, func([]byte), func()) error
	policy atomic.Pointer[collector.ReportingPolicy]
	sender *collector.Sender
	flows  collector.FlowMeter
	state  atomic.Value
	cancel context.CancelFunc
	done   chan struct{}
	lease  *time.Timer
}

func newNetwork(a *agent) *networkModule {
	m := &networkModule{cfg: *a.cfg.Capture}
	m.state.Store("off")
	var salt [32]byte
	rand.Read(salt[:])
	u, _ := url.Parse(a.cfg.Server)
	m.stream = collector.StreamConfig{Ports: m.cfg.Ports, OculaBasePath: u.Path, MaxFlows: 512, Salt: hex.EncodeToString(salt[:]), Reporting: m.policy.Load}
	m.sender = collector.NewSender(collector.BatchConfig{ServerURL: a.cfg.Server, HTTPClient: a.client, Token: a.cfg.Token, Mode: "unified", AgentVersion: version, QueueCapacity: 256, BatchSize: 30, Reporting: &m.policy, Logger: log.Default()})
	m.sender.StartBatches()
	return m
}
func (m *networkModule) close() {
	if m.cancel != nil {
		m.lease.Stop()
		m.cancel()
	}
	m.sender.ApplyReporting(nil, false)
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	if err := m.sender.Close(ctx); err != nil {
		log.Print("capture shutdown timeout")
	}
}
func (m *networkModule) apply(ctx context.Context, r reply, on bool) {
	m.sender.ApplyReporting(r.Reporting, on)
	if !on {
		if m.cancel != nil {
			m.lease.Stop()
			m.cancel()
		}
		m.flows.Apply("", "")
		m.state.Store("off")
		return
	}
	const ttl = 90 * time.Second
	ack := r.FlowAck
	if ack == "" {
		ack = r.FlowReject
	}
	m.flows.Apply(r.FlowEpoch, ack, r.FlowDNS, r.FlowProcess)
	if m.done != nil {
		select {
		case <-m.done:
			m.lease.Stop()
		default:
			m.lease.Reset(ttl)
			return
		}
	}
	worker, cancel := context.WithCancel(ctx)
	m.cancel = cancel
	m.lease = time.AfterFunc(ttl, cancel)
	m.done = make(chan struct{})
	m.state.Store("starting")
	go func() {
		defer close(m.done)
		defer cancel()
		stream := collector.NewStream(m.stream, m.sender)
		stream.StartCleanup(worker)
		defer stream.Stop()
		err := m.run(worker, m.cfg.Adapter, func(frame []byte) {
			if worker.Err() != nil {
				return
			}
			m.flows.Observe(frame)
			stream.ProcessPacket(frame)
		}, func() { m.state.Store("running") })
		if err != nil {
			log.Printf("capture: %v", err)
			m.state.Store("error")
		} else {
			m.state.Store("off")
		}
	}()
}
func (m *networkModule) snapshot(a *agent, payload, stats object) {
	report := m.sender.Stats()
	active, window := m.flows.Snapshot()
	stats["flowActive"] = active
	if window != nil {
		payload["flows"] = window
	}
	stats["reporting"] = report.Reporting
	stats["queued"] = report.Queued
	stats["sentEvents"] = int64(a.confirmed) + int64(report.SentEvents)
	stats["failedBatches"] = int64(a.failed) + int64(report.FailedBatches)
	stats["droppedCount"] = report.DroppedCount
	var ports []string
	for _, p := range m.cfg.Ports {
		ports = append(ports, strconv.Itoa(int(p)))
	}
	stats["modules"] = object{"applied": a.policy, "networkState": m.state.Load(), "iface": m.cfg.Adapter, "ports": strings.Join(ports, ","), "captured": report.SentEvents}
}
