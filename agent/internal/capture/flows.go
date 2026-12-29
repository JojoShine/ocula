package capture

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"net"
	"net/netip"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"ocula/agent/internal/protocol"
)

type tuple struct {
	local, remote netip.AddrPort
	proto         uint8
}

type volume struct {
	tx, rx                   uint64
	first, last, since       int64
	direction, domain        string
	closed, reused, conflict bool
	owner                    string
	synSeq                   uint32
	hasSyn                   bool
}

// FlowMeter shares the HTTP listener. Its lease expires independently of sniffing.
type FlowMeter struct {
	LookupTCP    func(time.Time) map[[2]netip.AddrPort]string
	mu           sync.Mutex
	enabled      atomic.Bool
	epoch        string
	start, until time.Time
	locals       map[netip.Addr]bool
	counts       map[tuple]volume
	previous     map[tuple]volume
	dns          *dnsCache
	process      bool
	snapshotMu   sync.Mutex
	probing      bool
	nextProbe    time.Time
	skipped      uint64
	pending      *protocol.FlowBatch
}

func (m *FlowMeter) Apply(epoch, ack string, options ...bool) {
	var locals map[netip.Addr]bool
	if epoch != "" {
		addresses, err := net.InterfaceAddrs()
		if err != nil {
			epoch = ""
		}
		locals = make(map[netip.Addr]bool)
		for _, a := range addresses {
			if p, err := netip.ParsePrefix(a.String()); err == nil {
				locals[p.Addr().Unmap()] = true
			}
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	process := epoch != "" && len(options) > 1 && options[1]
	dns := epoch != "" && len(options) > 0 && options[0]
	if epoch != m.epoch || !now.Before(m.until) || m.process != process || (m.dns != nil) != dns {
		m.start = now
		m.counts = make(map[tuple]volume)
		m.skipped = 0
		m.pending = nil
		m.previous = nil
		m.dns = nil
	}
	if m.pending != nil && m.pending.ID == ack {
		m.pending = nil
	}
	m.process = process
	if dns {
		if m.dns == nil {
			m.dns = newDNSCache()
		}
	} else {
		m.dns = nil
	}
	m.epoch = epoch
	m.locals = locals
	m.until = now.Add(2 * time.Minute)
	m.enabled.Store(epoch != "" && len(locals) > 0)
}

// Read only link/network headers and the two ports. Fragments and IPv6
// extension chains are excluded rather than guessing port offsets.
func packetPorts(b []byte) (src, dst netip.AddrPort, proto uint8, n uint64, transport []byte) {
	if len(b) < 14 {
		return
	}
	kind := binary.BigEndian.Uint16(b[12:])
	b = b[14:]
	if (kind == 0x8100 || kind == 0x88a8) && len(b) >= 4 {
		kind = binary.BigEndian.Uint16(b[2:])
		b = b[4:]
	}
	var s, d netip.Addr
	var offset, size int
	switch kind {
	case 0x0800:
		if len(b) < 20 || b[0]>>4 != 4 || binary.BigEndian.Uint16(b[6:])&0x3fff != 0 {
			return
		}
		offset = int(b[0]&15) * 4
		if offset < 20 {
			return
		}
		size = int(binary.BigEndian.Uint16(b[2:]))
		proto = b[9]
		s = netip.AddrFrom4([4]byte(b[12:16]))
		d = netip.AddrFrom4([4]byte(b[16:20]))
	case 0x86dd:
		if len(b) < 40 || b[0]>>4 != 6 {
			return
		}
		offset = 40
		size = 40 + int(binary.BigEndian.Uint16(b[4:]))
		proto = b[6]
		s = netip.AddrFrom16([16]byte(b[8:24])).Unmap()
		d = netip.AddrFrom16([16]byte(b[24:40])).Unmap()
	default:
		return
	}
	if size > len(b) || !((proto == 6 && size >= offset+20) || (proto == 17 && size >= offset+8)) || !s.IsGlobalUnicast() || !d.IsGlobalUnicast() {
		return
	}
	src = netip.AddrPortFrom(s, binary.BigEndian.Uint16(b[offset:]))
	dst = netip.AddrPortFrom(d, binary.BigEndian.Uint16(b[offset+2:]))
	if src.Port() != 0 && dst.Port() != 0 {
		n = uint64(size)
		transport = b[offset:size]
	}
	return
}

func (m *FlowMeter) Observe(b []byte) {
	if !m.enabled.Load() {
		return
	}
	src, dst, proto, n, transport := packetPorts(b)
	if n == 0 {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.enabled.Load() {
		return
	}
	now := time.Now()
	if !now.Before(m.until) {
		m.enabled.Store(false)
		return
	}
	out := m.locals[src.Addr()]
	if out == m.locals[dst.Addr()] {
		return
	}
	if !out {
		src, dst = dst, src
	}
	key := tuple{src, dst, proto}
	v, ok := m.counts[key]
	if !ok && len(m.counts) >= 2048 {
		m.skipped++
		return
	}
	stamp := now.UnixMilli()
	if !ok {
		old := m.previous[key]
		v.first = stamp
		v.since = stamp
		v.direction = "unknown"
		if !old.closed && old.last > stamp-150000 {
			v.since = old.since
			v.direction = old.direction
			v.hasSyn, v.synSeq = old.hasSyn, old.synSeq
			if proto == 6 && old.hasSyn && !old.reused {
				v.domain = old.domain
			}
		}
		if proto == 17 && v.direction == "unknown" {
			if out {
				v.direction = "udp_out"
			} else {
				v.direction = "udp_in"
			}
		}
	}
	if proto == 6 {
		flags := transport[13]
		if flags&0x12 == 0x02 {
			seq := binary.BigEndian.Uint32(transport[4:])
			if v.closed || v.hasSyn && v.synSeq != seq || !v.hasSyn && (ok || v.since < stamp) {
				v.since = stamp
				v.reused = ok
				v.domain = ""
				v.owner = ""
			}
			v.synSeq, v.hasSyn = seq, true
			v.closed = false
			if out {
				v.direction = "out"
			} else {
				v.direction = "in"
			}
		}
		if flags&5 != 0 {
			v.closed = true
		}
	}
	v.last = stamp
	if m.dns != nil {
		if dst.Port() == 53 {
			m.dns.transport(key, out, transport, now)
		}
		if !v.reused && (v.direction == "out" || v.direction == "udp_out") {
			if e := m.dns.names[dst.Addr()]; e.expiry.After(now) {
				if e.name == "" || v.domain != "" && v.domain != e.name {
					v.domain = ""
				} else {
					v.domain = e.name
				}
			}
		}
	}
	if out {
		v.tx += n
	} else {
		v.rx += n
	}
	m.counts[key] = v
	if !ok && m.process && !v.closed && !m.probing && !now.Before(m.nextProbe) {
		m.probing = true
		m.nextProbe = now.Add(3 * time.Second)
		go m.probeOwners(m.epoch, m.start)
	}
}

func (m *FlowMeter) Snapshot() (bool, *protocol.FlowBatch) {
	m.snapshotMu.Lock()
	defer m.snapshotMu.Unlock()
	m.mu.Lock()
	now := time.Now()
	if !m.enabled.Load() || !now.Before(m.until) {
		m.mu.Unlock()
		return false, nil
	}
	if m.pending != nil || now.Sub(m.start) < time.Minute {
		b := m.pending
		m.mu.Unlock()
		return true, b
	}
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		m.mu.Unlock()
		return true, nil
	}
	counts, process := m.counts, m.process
	b := &protocol.FlowBatch{ID: hex.EncodeToString(id[:]), Epoch: m.epoch, Start: m.start.UnixMilli(), End: now.UnixMilli(), Skipped: m.skipped, Rows: make([]protocol.Flow, 0, len(counts))}
	m.previous = counts
	m.counts = make(map[tuple]volume)
	m.skipped = 0
	m.start = now
	m.mu.Unlock()

	// Resolve optional metadata outside the packet path and retain small sessions too.
	var owners map[tuple]string
	if process && len(counts) > 0 {
		owners = m.processOwners(counts, 45*time.Millisecond)
	}
	for k, v := range counts {
		b.Tx += v.tx
		b.Rx += v.rx
		proto := "TCP"
		if k.proto == 17 {
			proto = "UDP"
		}
		// This tuple aggregates multiple connections. Keep the newest SYN in
		// previous for the next window, but do not attribute the combined bytes.
		if v.reused {
			v.direction, v.since, v.domain = "unknown", 0, ""
		}
		b.Rows = append(b.Rows, protocol.Flow{Local: k.local.Addr().String(), LocalPort: k.local.Port(), Remote: k.remote.Addr().String(), RemotePort: k.remote.Port(), Protocol: proto, Tx: v.tx, Rx: v.rx, Direction: v.direction, First: v.first, Last: v.last, Since: v.since, Domain: v.domain, Process: v.ownerName(k, owners)})
	}
	sort.Slice(b.Rows, func(i, j int) bool { return b.Rows[i].Tx+b.Rows[i].Rx > b.Rows[j].Tx+b.Rows[j].Rx })
	m.mu.Lock()
	defer m.mu.Unlock()
	if b.Epoch != m.epoch || m.start != now || !time.Now().Before(m.until) || !m.enabled.Load() {
		return false, nil
	}
	m.pending = b
	return true, b
}
