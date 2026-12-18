package capture

import (
	"net/netip"
	"testing"
	"time"
)

func TestFlowLeaseAndWindow(t *testing.T) {
	var m FlowMeter
	packet := []byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 8, 0, 0x45, 0, 0, 40, 0, 0, 0, 0, 64, 6, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2, 0, 80, 1, 2}
	packet = append(packet, make([]byte, 16)...)
	m.Observe(packet)
	if len(m.counts) > 0 {
		t.Fatal("disabled")
	}
	m.Apply("test", "")
	m.locals = map[netip.Addr]bool{netip.MustParseAddr("10.0.0.1"): true}
	m.enabled.Store(true)
	m.Observe(packet)
	packet[29], packet[33] = 2, 1
	packet[34], packet[35], packet[36], packet[37] = 1, 2, 0, 80
	m.Observe(packet)
	packet[20] = 32
	m.Observe(packet)
	m.Observe(packet[:13])
	m.start = time.Now().Add(-time.Minute)
	on, b := m.Snapshot()
	if !on || b == nil || len(b.Rows) != 1 || b.Rows[0].Tx != 40 || b.Rows[0].Rx != 40 || b.Rows[0].LocalPort != 80 {
		t.Fatalf("bad batch %+v", b)
	}
	if _, again := m.Snapshot(); again != b {
		t.Fatal("retry changed")
	}
	m.Apply("test", b.ID)
	if m.pending != nil {
		t.Fatal("ack")
	}
	m.until = time.Now().Add(-time.Second)
	if on, b := m.Snapshot(); on || b != nil {
		t.Fatal("expired")
	}
	m.Apply("", "")
	if m.enabled.Load() || len(m.counts) != 0 {
		t.Fatal("disable")
	}
}

func TestDirectionsAndSmallSessions(t *testing.T) {
	var m FlowMeter
	m.Apply("a", "")
	m.enabled.Store(true)
	m.locals = map[netip.Addr]bool{netip.MustParseAddr("10.0.0.1"): true}
	packet := []byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 8, 0, 0x45, 0, 0, 40, 0, 0, 0, 0, 64, 6, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2, 0, 80, 1, 2}
	packet = append(packet, make([]byte, 16)...)
	packet[47] = 2
	for i := 0; i < 230; i++ {
		packet[37] = byte(i)
		m.Observe(packet)
	}
	packet[29], packet[33] = 2, 1
	m.Observe(packet)
	m.start = time.Now().Add(-time.Minute)
	_, b := m.Snapshot()
	if len(b.Rows) != 231 || b.Omitted != 0 {
		t.Fatal("lost small sessions")
	}
	outbound := 0
	for _, r := range b.Rows {
		if r.Direction == "out" {
			outbound++
		}
	}
	if outbound != 230 {
		t.Fatal("bad initiator")
	}
	if procEndpoint("0100007F:01BB").String() != "127.0.0.1:443" {
		t.Fatal("socket")
	}
}
func TestPassiveDNS(t *testing.T) {
	d := newDNSCache()
	b := []byte{1, 2, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, 'x', 4, 't', 'e', 's', 't', 0, 0, 1, 0, 1}
	now := time.Now()
	d.observe(tuple{}, true, b, now)
	b[2] = 129
	b[7] = 1
	b = append(b, 192, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1)
	d.observe(tuple{}, false, b, now)
	ip := netip.MustParseAddr("192.0.2.1")
	if d.lookup(ip, now) != "x.test" || d.lookup(ip, now.Add(time.Minute)) != "" {
		t.Fatal("answer or TTL")
	}
	if _, p := dnsName([]byte{192, 0}, 0); p != 0 {
		t.Fatal("pointer loop")
	}
}

func TestTCPReuseKeepsAllBytesWithoutClaimingOneConnection(t *testing.T) {
	var m FlowMeter
	m.Apply("test", "")
	m.enabled.Store(true)
	m.locals = map[netip.Addr]bool{netip.MustParseAddr("10.0.0.1"): true}
	packet := []byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 8, 0, 0x45, 0, 0, 40, 0, 0, 0, 0, 64, 6, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2, 0, 80, 1, 2}
	packet = append(packet, make([]byte, 16)...)
	packet[47] = 2
	m.Observe(packet)
	m.Observe(packet) // retransmission
	for k, v := range m.counts {
		if v.reused {
			t.Fatal("retransmission is not port reuse")
		}
		v.first -= 500
		v.since = v.first
		v.owner, v.domain = "old", "old.test"
		m.counts[k] = v
	}
	packet[41]++
	m.Observe(packet)
	m.start = time.Now().Add(-time.Minute)
	_, b := m.Snapshot()
	r := b.Rows[0]
	if b.Tx != 120 || r.Tx != b.Tx || r.Since != 0 || r.Direction != "unknown" || r.First >= r.Last || r.Process != "" || r.Domain != "" {
		t.Fatalf("invalid reused tuple %+v", r)
	}
	m.Apply("test", b.ID)
	m.locals = map[netip.Addr]bool{netip.MustParseAddr("10.0.0.1"): true}
	packet[47] = 16
	m.Observe(packet)
	m.start = time.Now().Add(-time.Minute)
	_, next := m.Snapshot()
	if next.Rows[0].Since != r.Last || next.Rows[0].Direction != "out" {
		t.Fatal("next window lost the most recent connection")
	}
}
