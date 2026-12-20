package reporter

import (
	"strings"
	"time"

	"ocula/agent/internal/protocol"
)

func (r *Reporter) secureReporting() bool {
	return r.cfg.Mode == protocol.ModeUnified && strings.HasPrefix(r.cfg.ServerURL, "https://") && r.cfg.Token != ""
}

func (r *Reporter) applyReporting(policy *protocol.ReportingPolicy, network bool) {
	if r.cfg.Reporting == nil {
		return
	}
	if policy == nil && r.cfg.Reporting.Load() == nil {
		return
	}
	next := &protocol.ReportingPolicy{}
	if policy != nil && policy.Revision != "" && len(policy.Scopes) <= 128 && network && r.secureReporting() {
		next = policy
		next.Until = time.Now().Add(3 * r.cfg.HeartbeatInterval)
	}
	r.cfg.Reporting.Store(next)
}

// Recheck buffered events on retries and before following a risk receipt.
func (r *Reporter) authorizedEvents(events []protocol.IngestEvent) []protocol.IngestEvent {
	if r.cfg.Reporting == nil {
		return events
	}
	p := r.cfg.Reporting.Load()
	if p == nil {
		return events
	}
	active := time.Now().Before(p.Until)
	var copyEvents []protocol.IngestEvent
	for i, e := range events {
		if !e.HasBusiness && !e.HasPacket && e.PassiveHTTP == nil {
			continue
		}
		validRoute := e.PacketRouteID == ""
		if !validRoute {
			for _, route := range p.ProxyScopes {
				if route.ID == e.PacketRouteID {
					validRoute = true
					break
				}
			}
		}
		if active && validRoute && e.ReportingRevision == p.Revision && !e.HasBusiness && (p.Packets || !e.HasPacket) && (p.Passive || e.PassiveHTTP == nil) {
			continue
		}
		if copyEvents == nil {
			copyEvents = append([]protocol.IngestEvent(nil), events...)
		}
		e.PacketRouteID = ""
		e.PassiveHTTP, e.Packet, e.Business = nil, nil, nil
		e.HasBusiness, e.HasPacket = false, false
		e.SampleReady, e.PasswordCheck = false, ""
		copyEvents[i] = e
	}
	if copyEvents != nil {
		return copyEvents
	}
	return events
}

func (r *Reporter) reportingStats() *protocol.ReportingStats {
	s := &protocol.ReportingStats{HTTPS: r.secureReporting(), Passive: r.passiveCount.Load(), Packets: r.packetCount.Load(), LastPassive: r.lastPassive.Load(), LastPacket: r.lastPacket.Load(), Errors: r.reportErrors.Load()}
	if p := r.cfg.Reporting.Load(); p != nil && time.Now().Before(p.Until) {
		s.Revision = p.Revision
	}
	return s
}
