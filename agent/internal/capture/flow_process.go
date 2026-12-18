package capture

import (
	"bufio"
	"encoding/hex"
	"io"
	"net/netip"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"

	"ocula/agent/internal/flowowner"
)

func procEndpoint(raw string) netip.AddrPort {
	host, port, _ := strings.Cut(raw, ":")
	b, err := hex.DecodeString(host)
	if err != nil || (len(b) != 4 && len(b) != 16) {
		return netip.AddrPort{}
	}
	for i := 0; i < len(b); i += 4 {
		b[i], b[i+1], b[i+2], b[i+3] = b[i+3], b[i+2], b[i+1], b[i]
	}
	a, ok := netip.AddrFromSlice(b)
	n, err := strconv.ParseUint(port, 16, 16)
	if !ok || err != nil {
		return netip.AddrPort{}
	}
	return netip.AddrPortFrom(a.Unmap(), uint16(n))
}

// Only resolve live sockets that matched a captured tuple.
func processOwners(counts map[tuple]volume, budget time.Duration) map[tuple]string {
	if runtime.GOOS != "linux" {
		return nil
	}
	limit := time.Now().Add(budget)
	inodes := map[uint64]tuple{}
	for _, name := range []string{"tcp", "tcp6", "udp", "udp6"} {
		if !time.Now().Before(limit) {
			return nil
		}
		f, err := os.Open("/proc/net/" + name)
		if err != nil {
			continue
		}
		proto := uint8(6)
		if strings.HasPrefix(name, "udp") {
			proto = 17
		}
		scanner := bufio.NewScanner(io.LimitReader(f, 512*1024))
		for time.Now().Before(limit) && scanner.Scan() {
			fields := strings.Fields(scanner.Text())
			if len(fields) < 10 || fields[9] == "0" {
				continue
			}
			t := tuple{procEndpoint(fields[1]), procEndpoint(fields[2]), proto}
			if v, ok := counts[t]; ok && !v.closed && !v.reused {
				if id, err := strconv.ParseUint(fields[9], 10, 64); err == nil {
					inodes[id] = t
				}
			}
		}
		f.Close()
	}
	if len(inodes) == 0 {
		return nil
	}
	ids := make([]uint64, 0, len(inodes))
	for id := range inodes {
		ids = append(ids, id)
	}
	found := map[tuple]string{}
	for id, name := range flowowner.Lookup(ids, limit) {
		t, ok := inodes[id]
		if !ok {
			continue
		}
		if prior, exists := found[t]; exists && prior != name {
			name = ""
		}
		found[t] = name
	}
	return found
}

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
		owners = processOwners(pending, 18*time.Millisecond)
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
