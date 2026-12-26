//go:build unix

package hostmetrics

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestEvidence(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "var/log/nginx")
	os.MkdirAll(dir, 0700)
	path := dir + "/error.log"
	os.WriteFile(path, []byte("before\nupstream timed out, client: PRIVATE\nafter\nother, client: upstream timed out\n"), 0600)
	s := serviceSampler{root: root}
	items := s.evidence("nginxTimeout")
	if len(items) != 1 || items[0].Lines[items[0].Hit] != "upstream timed out, client: PRIVATE" || items[0].Lines[0] != "before" || items[0].Lines[2] != "after" {
		t.Fatal("incorrect context")
	}
	if s.evidence("../../etc/passwd") != nil {
		t.Fatal("accepted arbitrary input")
	}
	os.Remove(path)
	os.Symlink("/etc/passwd", path)
	if s.evidence("nginxTimeout") != nil {
		t.Fatal("followed symlink")
	}
	id := strings.Repeat("b", 64)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1.44/containers/json":
			fmt.Fprintf(w, `[{"Id":"%s","Names":["/demo"],"Ports":[{"PublicPort":9000,"Type":"tcp"}]}]`, id)
		case "/v1.44/containers/" + id + "/logs":
			for _, line := range []string{"panic: foo\n", "stack\n"} {
				header := make([]byte, 8)
				header[0] = 2
				binary.BigEndian.PutUint32(header[4:], uint32(len(line)))
				w.Write(header)
				w.Write([]byte(line))
			}
		default:
			t.Error("unexpected endpoint")
		}
	}))
	defer srv.Close()
	s.client, s.base = srv.Client(), srv.URL
	result := s.evidence("dockerCrash")
	if len(result) != 1 || result[0].Source != "demo" || strings.Join(result[0].Lines, "|") != "panic: foo|stack" || result[0].Ports[0] != 9000 {
		t.Fatal("container evidence")
	}
}

func TestCaptureFromIncrementBeforeRotation(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "var/log/nginx")
	os.MkdirAll(dir, 0700)
	path := dir + "/error.log"
	os.WriteFile(path, []byte("upstream timed out OLD\n"), 0600)
	buf := LogBuffer{}
	s := serviceSampler{root: root, buffer: buf}
	now := time.Now()
	s.sample(now, true, false)
	os.WriteFile(path, []byte("upstream timed out OLD\nbefore\nupstream timed out FIRST\nupstream timed out LAST\nafter\n"), 0600)
	s.sample(now.Add(time.Second), true, false)
	os.Remove(path)
	got := buf.Snapshot(now.Add(time.Minute))["nginxTimeout"]
	if len(got.Counts) != 1 || got.Counts[0].Hits != 2 || got.First.Lines[got.First.Hit] != "upstream timed out FIRST" || got.Latest.Lines[got.Latest.Hit] != "upstream timed out LAST" {
		t.Fatal("lost incremental evidence")
	}
	b, _ := json.Marshal(Snapshot{Evidence: buf.Snapshot(now.Add(time.Minute))})
	if strings.Contains(string(b), "FIRST") || len(buf.Snapshot(now.Add(6*time.Minute))) != 0 {
		t.Fatal("heartbeat exposed log or window did not expire")
	}
}
