package hostmetrics

import (
	"os"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestLocalMounts(t *testing.T) {
	input := `1 0 8:1 / / rw - ext4 /dev/vda1 rw
2 0 8:2 / /data\040disk rw - xfs /dev/mapper/data rw
3 0 8:2 / /copy rw - xfs /dev/mapper/data rw
4 0 0:1 / /remote rw - nfs host:/share rw
5 0 8:2 /dir /bind rw - ext4 /dev/vda2 rw
6 0 0:2 / /tmp rw - tmpfs tmpfs rw
7 0 8:3 / /gone rw - ext4 /dev/vda3 rw
8 0 7:2 / /snap rw - ext4 /dev/loop2 rw`
	got := localMounts(strings.NewReader(input), func(path string, st *syscall.Statfs_t) error {
		if path == "/gone" {
			return syscall.ENOENT
		}
		if path != "/data disk" {
			t.Fatalf("unexpected statfs on %q", path)
		}
		st.Blocks, st.Bsize, st.Bfree, st.Bavail = 100, 4096, 35, 30
		return nil
	})
	if len(got) != 1 || got[0] != (Mount{Path: "/data disk", Total: 409600, Used: 266240, Available: 122880}) {
		t.Fatalf("unexpected mounts: %v", got)
	}
}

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
