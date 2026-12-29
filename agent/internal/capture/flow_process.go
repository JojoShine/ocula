package capture

import "time"

// Live lookups run off the packet path and never block a later window. Sample
// at most once per three seconds, only when there's a new socket to resolve.
func (m *FlowMeter) probeOwners(epoch string, start time.Time) {
	m.mu.Lock()
	if !m.probeValid(epoch, start) {
		m.probing = false
		m.mu.Unlock()
		return
	}
	pending := make(map[tuple]volume)
	for k, v := range m.counts {
		if !v.closed && !v.reused && !v.conflict && v.owner == "" {
			pending[k] = v
		}
	}
	m.mu.Unlock()
	var owners map[tuple]string
	if len(pending) > 0 {
		owners = m.processOwners(pending, 18*time.Millisecond)
	}
	m.mu.Lock()
	m.probing = false
	defer m.mu.Unlock()
	if !m.probeValid(epoch, start) {
		return
	}
	for k, name := range owners {
		v, ok := m.counts[k]
		if !ok || v.reused || v.since != pending[k].since {
			continue
		}
		v.owner = name
		v.conflict = name == ""
		m.counts[k] = v
	}
}

func (m *FlowMeter) probeValid(epoch string, start time.Time) bool {
	return m.process && m.epoch == epoch && m.start == start && time.Now().Before(m.until)
}

func (v volume) ownerName(k tuple, final map[tuple]string) string {
	if v.reused || v.conflict {
		return ""
	}
	current, ok := final[k]
	if !ok {
		return v.owner
	}
	if v.owner != "" && v.owner != current {
		return ""
	}
	return current
}
