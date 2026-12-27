package hostmetrics

import (
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestLanding(t *testing.T) {
	dir := t.TempDir()
	old := filepath.Join(dir, "old")
	must := func(err error) {
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.WriteFile(old, []byte("existing"), 0600))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	read := NewLanding(ctx, dir)
	if read().Watched != 1 {
		t.Fatal("missing watch")
	}
	for i := 0; i < 10; i++ {
		path := filepath.Join(dir, fmt.Sprintf("gone%d", i))
		must(os.WriteFile(path, []byte("temporary"), 0600))
		must(os.Remove(path))
	}
	body := []byte("safe fixture")
	must(os.WriteFile(filepath.Join(dir, "fresh"), body, 0600))
	if os.Geteuid() == 0 {
		must(os.Chown(filepath.Join(dir, "fresh"), 1000, 1000))
	}
	must(os.Symlink(old, filepath.Join(dir, "link")))
	must(os.Rename(filepath.Join(dir, "link"), filepath.Join(dir, "movedlink")))
	must(syscall.Mkfifo(filepath.Join(dir, "fifo"), 0600))
	must(os.Rename(filepath.Join(dir, "fifo"), filepath.Join(dir, "movedfifo")))
	must(os.Rename(old, filepath.Join(dir, "moved")))
	var files []Executable
	for i := 0; i < 75; i++ {
		time.Sleep(100 * time.Millisecond)
		s := read()
		files = append(files, s.Files...)
		if s.Scanned >= 2 {
			if s.Errors != 0 || s.Skipped != 12 || len(files) != 2 || files[0].SHA != fmt.Sprintf("%x", sha256.Sum256(body)) || files[1].Name != "moved" {
				t.Fatalf("%+v", s)
			}
			return
		}
	}
	t.Fatal("no landing snapshot")
}
func TestLandingLimits(t *testing.T) {
	dir := t.TempDir()
	f, err := os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	name := filepath.Join(dir, "big")
	if err = os.WriteFile(name, []byte("test"), 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.Truncate(name, smallLimit+1); err != nil {
		t.Fatal(err)
	}
	budget := int64(largeLimit)
	for _, n := range []string{"big", "../big", "/etc/hosts"} {
		e, err := landedFile(context.Background(), int(f.Fd()), n, &budget, false)
		if err != nil || e.SHA != "" || budget != largeLimit {
			t.Fatal(n)
		}
	}
}
