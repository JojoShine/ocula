package hostmetrics

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

func TestExecutableIntel(t *testing.T) {
	root := t.TempDir()
	f := filepath.Join(root, "app")
	os.WriteFile(f, []byte("abc"), 0700)
	for _, p := range []string{"1", "2"} {
		os.Mkdir(filepath.Join(root, p), 0700)
		os.Symlink(f, filepath.Join(root, p, "exe"))
	}
	cache := map[fileKey]Executable{}
	result := processScan(context.Background(), root, cache, time.Now())
	if len(result.Files) != 1 || result.Files[0].SHA != "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" || result.Scanned != 1 {
		t.Fatal(result)
	}
	if processScan(context.Background(), root, cache, time.Now()).Scanned != 0 {
		t.Fatal("re-read unchanged file")
	}
	os.WriteFile(f, []byte("abcd"), 0700)
	if processScan(context.Background(), root, cache, time.Now()).Scanned != 1 {
		t.Fatal("missed update")
	}
	os.Remove(f)
	if len(processScan(context.Background(), root, cache, time.Now()).Files) != 0 || len(cache) != 0 {
		t.Fatal("stale executable")
	}
}

func TestExecutableIntelLarge(t *testing.T) {
	root := t.TempDir()
	for i, size := range []int64{33 << 20, 33 << 20, 33 << 20, 33 << 20, (512 << 20) + 1, 3} {
		dir := filepath.Join(root, strconv.Itoa(i))
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
		target := filepath.Join(dir, "app")
		if err := os.WriteFile(target, []byte("abc"), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.Truncate(target, size); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, filepath.Join(dir, "exe")); err != nil {
			t.Fatal(err)
		}
	}
	cache := map[fileKey]Executable{}
	scan := func() *IntelSnapshot { return processScan(context.Background(), root, cache, time.Now()) }
	start := time.Now()
	first := scan()
	if !first.pendingLarge || first.Scanned != 4 || len(first.Files) != 4 || first.Skipped != 2 || first.Errors != 0 || time.Since(start) < 6*time.Second {
		t.Fatal("batch or rate limit", first, time.Since(start))
	}
	if s := scan(); s.pendingLarge || s.Scanned != 1 || len(s.Files) != 5 || s.Skipped != 1 || s.Errors != 0 {
		t.Fatal(s)
	}
	if s := scan(); s.Scanned != 0 || s.Skipped != 1 || len(s.Files) != 5 {
		t.Fatal(s)
	}
}

func TestExecutableIntelBackoff(t *testing.T) {
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "pressure"), 0700); err != nil {
		t.Fatal(err)
	}
	const size = 64 << 20
	for name, raw := range map[string]string{
		"pressure/cpu":    "some avg10=20.00 avg60=0.00",
		"pressure/io":     "some avg10=5.01 avg60=0.00",
		"pressure/memory": "some avg10=1.00 avg60=0.00",
		"meminfo":         "MemAvailable:   536000 kB\n",
	} {
		path := filepath.Join(root, name)
		if err := os.WriteFile(path, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := hashExecutable(context.Background(), root, nil, size); err != errBusy {
			t.Fatal(name, err)
		}
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := hashExecutable(ctx, root, nil, size); err != context.Canceled {
		t.Fatal(err)
	}
}
