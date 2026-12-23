package hostmetrics

import (
	"net"
	"testing"
	"testing/fstest"
	"time"
)

func TestHostSystem(t *testing.T) {
	files := fstest.MapFS{
		"usr/lib/os-release":        {Data: []byte("ID=centos\nNAME='CentOS Linux'\nVERSION_ID=7\n")},
		"proc/sys/kernel/osrelease": {Data: []byte("3.10.0-514.el7.x86_64\n")},
	}
	s := sampler{fs: files}
	old := s.sample(time.Now())
	if old.OSID != "centos" || old.OSName != "CentOS Linux" || old.OSVersion != "7" || old.Kernel != "3.10.0-514.el7.x86_64" {
		t.Fatal("missing fallback release or kernel")
	}
	files["etc/os-release"] = &fstest.MapFile{Data: []byte("ID=ubuntu\nPRETTY_NAME=\"Ubuntu 22.04.5 LTS\"\nNAME=Ubuntu")}
	current := s.sample(time.Now())
	if current.OSID != "ubuntu" || current.OSName != "Ubuntu 22.04.5 LTS" || current.OSVersion != "" {
		t.Fatal("expected local release to take precedence")
	}
}

func TestHostSamples(t *testing.T) {
	f := fstest.MapFS{}
	put := func(k, v string) { f[k] = &fstest.MapFile{Data: []byte(v)} }
	put("proc/meminfo", "MemTotal: 1000 kB\nMemFree: 100 kB\nMemAvailable: 350 kB\n")
	put("proc/loadavg", "0.25 1.20 2.15 1/10 22")
	put("proc/stat", "cpu 100 0 20 180 0 0 0 0 20 0\ncpu0 1\ncpu1 1\n")
	put("proc/net/snmp", "Ip: unused\nTcp: CurrEstab OutSegs RetransSegs\nTcp: 4 102 10\n")
	put("sys/block/vda/stat", "0 0 20 0 0 0 90 0")
	put("sys/class/net/eth0/statistics/rx_bytes", "1000")
	put("sys/class/net/eth0/statistics/tx_bytes", "2000")
	s := sampler{fs: f, config: Config{Interface: "eth0", Disk: "vda"}}
	now := time.Now()
	first := s.sample(now)
	for _, k := range []string{"cpuPct", "readBps", "rxBps", "retransPerSec"} {
		if _, ok := first.Values[k]; ok {
			t.Errorf("first sample reported %s", k)
		}
	}
	put("proc/stat", "cpu 120 0 25 245 10 0 0 0 40 0\ncpu0 1\ncpu1 1\n")
	put("proc/net/snmp", "Tcp: CurrEstab OutSegs RetransSegs\nTcp: 7 152 12\n")
	put("sys/block/vda/stat", "0 0 40 0 0 0 130 0")
	put("sys/class/net/eth0/statistics/rx_bytes", "1200")
	got := s.sample(now.Add(10 * time.Second))
	for k, v := range map[string]float64{"cores": 2, "cpuPct": 25, "load1": 0.25, "load5": 1.2, "load15": 2.15, "memTotal": 1024000, "memAvailable": 358400, "tcp": 7, "retransPerSec": 0.2, "readBps": 1024, "writeBps": 2048, "rxBps": 20, "txBps": 0, "intervalSec": 10} {
		if n, ok := got.Values[k]; !ok || n != v {
			t.Errorf("%s=%v, present=%v, want %v", k, n, ok, v)
		}
	}
	put("proc/stat", "cpu 0 0 0 1 0 0 0 0")
	put("proc/meminfo", "MemTotal: 20 kB")
	put("proc/loadavg", "NaN")
	put("sys/class/net/eth0/statistics/rx_bytes", "4")
	put("sys/block/vda/stat", "bad")
	got = s.sample(now.Add(20 * time.Second))
	for _, k := range []string{"cpuPct", "memAvailable", "load1", "rxBps", "readBps"} {
		if _, ok := got.Values[k]; ok {
			t.Errorf("invalid %s reported", k)
		}
	}
	if _, ok := s.sample(now.Add(10 * time.Minute)).Values["txBps"]; ok {
		t.Error("stale rate")
	}
}

func TestInterfaceIP(t *testing.T) {
	addresses := []net.Addr{
		&net.IPNet{IP: net.ParseIP("127.0.0.1")},
		&net.IPNet{IP: net.ParseIP("fe80::1")},
		&net.IPNet{IP: net.ParseIP("2001:db8::1")},
		&net.IPNet{IP: net.ParseIP("10.1.2.3")},
	}
	if interfaceIP(addresses[:2]) != "" || interfaceIP(addresses[:3]) != "2001:db8::1" || interfaceIP(addresses) != "10.1.2.3" {
		t.Fatal("unexpected monitored address")
	}
}
