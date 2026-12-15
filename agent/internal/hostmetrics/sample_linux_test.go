package hostmetrics

import (
	"os"
	"testing"
	"time"
)

func TestLinuxSnapshot(t *testing.T) {
	sample := New(&Config{Interface: "../invalid", Disk: "../invalid"})
	first := sample()
	if first.Interface != "" || first.Disk != "" {
		t.Fatal("unsafe device name")
	}
	for _, key := range []string{"cores", "memTotal", "rootTotal"} {
		if first.Values[key] <= 0 {
			t.Errorf("missing %s", key)
		}
	}
	dev, disk := os.Getenv("OCULA_TEST_IFACE"), os.Getenv("OCULA_TEST_DISK")
	if dev == "" || disk == "" {
		return
	}
	sample = New(&Config{Interface: dev, Disk: disk})
	sample()
	time.Sleep(2 * time.Second)
	next := sample()
	for _, key := range []string{"cpuPct", "memAvailable", "rootUsed", "rootAvailable", "tcp", "load1", "rxBps", "txBps", "readBps", "writeBps", "retransPerSec"} {
		if _, ok := next.Values[key]; !ok {
			t.Errorf("missing %s", key)
		}
	}
	t.Log(next.Values)
}
