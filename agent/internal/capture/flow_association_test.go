package capture

import (
	"net"
	"net/netip"
	"runtime"
	"testing"
	"time"
)

func TestTCPDNSChainAndConflict(t *testing.T) {
	now := time.Now()
	d := newDNSCache()
	k := tuple{proto: 6}
	ip := netip.MustParseAddr("192.0.2.10")
	frame := func(b []byte) []byte {
		tcp := make([]byte, 22)
		tcp[12] = 5 << 4
		tcp[21] = byte(len(b))
		return append(tcp, b...)
	}
	q := []byte{0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, 'x', 4, 't', 'e', 's', 't', 0, 0, 1, 0, 1}
	reply := append([]byte{}, q...)
	reply[2], reply[7] = 129, 2
	// A precedes the alias. The CNAME TTL limits the whole chain.
	reply = append(reply, 1, 'y', 192, 14, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 10)
	reply = append(reply, 192, 12, 0, 5, 0, 1, 0, 0, 0, 4, 0, 4, 1, 'y', 192, 14)
	d.transport(k, false, frame(reply), now)
	if len(d.names) != 0 {
		t.Fatal("unsolicited")
	}
	d.transport(k, true, frame(q), now)
	d.transport(k, false, frame(reply)[:40], now)
	if len(d.names) != 0 {
		t.Fatal("partial TCP")
	}
	d.transport(k, false, frame(reply), now)
	if d.lookup(ip, now) != "x.test" || d.lookup(ip, now.Add(4*time.Second)) != "" {
		t.Fatal("chain/ttl")
	}
	q[13], reply[13] = 'z', 'z'
	reply[len(reply)-7] = 9 // CNAME TTL, not the encoded name length
	d.transport(k, true, frame(q), now)
	d.transport(k, false, frame(reply), now)
	if d.lookup(ip, now) != "" || d.lookup(ip, now.Add(5*time.Second)) != "" {
		t.Fatal("shared IP")
	}
}

func TestEarlyOwnerAndConsent(t *testing.T) {
	var m FlowMeter
	m.Apply("test", "", true, true)
	k := tuple{proto: 6}
	v := volume{owner: "one", closed: true}
	if v.ownerName(k, nil) != "one" || v.ownerName(k, map[tuple]string{k: "other"}) != "" {
		t.Fatal("owner conflict")
	}
	v.reused = true
	if v.ownerName(k, nil) != "" {
		t.Fatal("port reuse")
	}
	m.counts[k] = v
	m.Apply("test", "", false, false)
	if len(m.counts) > 0 || m.dns != nil || m.process {
		t.Fatal("revoked state")
	}
}

func TestLiveSocketBeforeWindowCloses(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux procfs")
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	conn, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	peer, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	k := tuple{netip.MustParseAddrPort(conn.LocalAddr().String()), netip.MustParseAddrPort(conn.RemoteAddr().String()), 6}
	var m FlowMeter
	m.Apply("test", "", false, true)
	m.start = time.Now().Add(-time.Minute)
	m.counts[k] = volume{since: 100}
	for i := 0; i < 4 && m.counts[k].owner == ""; i++ {
		m.probeOwners(m.epoch, m.start)
	}
	if m.counts[k].owner == "" {
		t.Fatal("own socket not resolved")
	}
	conn.Close()
	v := m.counts[k]
	v.closed = true
	m.counts[k] = v
	_, b := m.Snapshot()
	if b == nil || len(b.Rows) != 1 || b.Rows[0].Process == "" {
		t.Fatal("lost early owner after close")
	}
}
