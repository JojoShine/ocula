package main

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ocula/agent/collector"
)

func TestSocketTableBounds(t *testing.T) {
	b := make([]byte, 28)
	b[0], b[4], b[24] = 1, 5, 42
	copy(b[8:], []byte{192, 0, 2, 3})
	copy(b[16:], []byte{192, 0, 2, 4})
	binary.BigEndian.PutUint16(b[12:], 443)
	binary.BigEndian.PutUint16(b[20:], 50505)
	calls := 0
	visit := func(state uint32, l, r netip.AddrPort, pid uint32) {
		calls++
		if state != 5 || l.String() != "192.0.2.3:443" || r.String() != "192.0.2.4:50505" || pid != 42 {
			t.Fatal(state, l, r, pid)
		}
	}
	if !tcpRows(b, visit) || tcpRows(b[:27], visit) || tcpRows(nil, visit) || calls != 1 {
		t.Fatal("invalid TCP table")
	}
}
func TestIISDiscoveryBoundedAndStable(t *testing.T) {
	root := t.TempDir()
	for _, dir := range []string{"W3SVC1", "W3SVC2", "W3SVC3", "W3SVC4", "W3SVC5", "W3SVC6", "W3SVC7", "W3SVC8", "W3SVC9", "other"} {
		if err := os.Mkdir(filepath.Join(root, dir), 0700); err != nil {
			t.Fatal(err)
		}
	}
	sites := discoverIIS(root, map[string]string{"custom": filepath.Join(root, "W3SVC2")})
	if sites["custom"] == "" || sites["W3SVC2"] != "" || sites["other"] != "" || len(sites) != 8 {
		t.Fatal(sites)
	}
}
func TestApprovedUpdatePinnedToLocalPackage(t *testing.T) {
	body := []byte("fixture")
	pin := fmt.Sprintf("%x", sha256.Sum256(body))
	a, _ := fixture(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+token || r.URL.Path != "/ocula/api/v1/agents/windows-update" || r.Method != "POST" {
			t.Error("incorrect update scope")
		}
		w.Write(body)
	})
	if _, err := a.approvedPackage(context.Background(), strings.Repeat("0", 64)); err == nil {
		t.Fatal("modified package accepted")
	}
	if _, err := a.approvedPackage(context.Background(), pin); err != nil {
		t.Fatal(err)
	}
}
func TestCapturePolicyAndShutdown(t *testing.T) {
	a, _ := fixture(t, func(http.ResponseWriter, *http.Request) { t.Error("unexpected request") })
	ctx := context.Background()
	r := reply{Policy: &policy{Network: true, Inventory: true}}
	if err := a.applyPolicy(ctx, nil, r); err != nil || a.policy.Inventory || a.policy.Network {
		t.Fatal("missing local authorization", err)
	}
	cfg := captureConfig{Adapter: "{00000000-1111-2222-3333-444444444444}", Ports: []uint16{80}}
	if !cfg.valid() {
		t.Fatal("valid local adapter rejected")
	}
	for _, bad := range []captureConfig{{Adapter: "any", Ports: cfg.Ports}, {Adapter: cfg.Adapter}, {Adapter: cfg.Adapter, Ports: []uint16{0}}, {Adapter: cfg.Adapter, Ports: []uint16{80, 80}}} {
		if bad.valid() {
			t.Fatal("unbounded capture")
		}
	}
	a.cfg.Capture = &cfg
	m := newNetwork(a)
	defer m.close()
	started := make(chan struct{})
	m.run = func(ctx context.Context, _ string, _ func([]byte), ready func()) error {
		ready()
		close(started)
		<-ctx.Done()
		return nil
	}
	a.network = m
	r.Policy.Host = true
	if err := a.applyPolicy(ctx, nil, r); err != nil || !a.policy.Inventory || !a.policy.Network {
		t.Fatal(err)
	}
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("not started")
	}
	if err := a.applyPolicy(ctx, nil, reply{Policy: &policy{}}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-m.done:
	case <-time.After(time.Second):
		t.Fatal("not stopped")
	}
}
func TestGuardDedicatedLease(t *testing.T) {
	now := time.Unix(2000000000, 0)
	host := "example.test"
	for _, tc := range []struct {
		ip, mode string
		allowed  bool
	}{{"8.8.8.8", "both", true}, {"8.8.8.8", "nginx", false}, {"10.0.0.1", "both", false}, {"1.1.1.1", "both", false}} {
		b, err := json.Marshal(object{"host": host, "revision": strings.Repeat("a", 64), "blocks": []object{{"ip": tc.ip, "mode": tc.mode, "until": now.Unix() + 45}}})
		if err != nil {
			t.Fatal(err)
		}
		_, ips, until, err := collector.FirewallPlan(b, host, []string{"1.1.1.0/24"}, now)
		if tc.allowed != (err == nil) || err == nil && (len(ips) != 1 || until.Sub(now) > 15*time.Second) {
			t.Fatal(tc, err, ips)
		}
	}
}
func TestInventoryAllowlist(t *testing.T) {
	a := audit{}
	a.add("node", "20.1.2")
	a.add("node", "20.1.2")
	a.add("node", "bad value")
	if len(a.Components) != 1 {
		t.Fatal(a.Components)
	}
}

func TestCaptureStopsOnLostHeartbeat(t *testing.T) {
	a, _ := fixture(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusUnauthorized) })
	a.cfg.Capture = &captureConfig{Adapter: "{00000000-1111-2222-3333-444444444444}", Ports: []uint16{80}}
	m := newNetwork(a)
	defer m.close()
	m.run = func(ctx context.Context, _ string, _ func([]byte), ready func()) error {
		ready()
		<-ctx.Done()
		return nil
	}
	a.network = m
	ctx := context.Background()
	if err := a.applyPolicy(ctx, nil, reply{Policy: &policy{Network: true}}); err != nil {
		t.Fatal(err)
	}
	if err := a.tick(ctx, nil, nil); err == nil || a.policy.Network {
		t.Fatal("heartbeat rejected but capture remains authorized")
	}
	select {
	case <-m.done:
	case <-time.After(time.Second):
		t.Fatal("idle adapter was not closed")
	}
}
