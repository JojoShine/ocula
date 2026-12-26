//go:build unix

package hostmetrics

import (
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

func TestServiceLogs(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "usr/local/nginx/logs")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	const line = "2026/12/26 20:20:31 [error] 21#0: *3 upstream timed out (110: Connection timed out) while reading response header from upstream, client: PRIVATE\n"
	path := dir + "/error.log"
	if err := os.WriteFile(path, []byte(line), 0600); err != nil {
		t.Fatal(err)
	}
	id := strings.Repeat("a", 64)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" {
			t.Error("non-read request")
		}
		switch r.URL.Path {
		case "/v1.44/containers/json":
			fmt.Fprintf(w, `[{"Id":"%s","Names":["/orders"],"Ports":[{"Type":"tcp","PublicPort":9000}]}]`, id)
		case "/v1.44/containers/" + id + "/logs":
			if r.URL.Query().Get("since") != "1000" {
				return
			}
			fmt.Fprint(w, "\x02\x00\x00\x00\x00\x00\x00\x14panic: PRIVATE\njava.lang.OutOfMemoryError: PRIVATE\nSQLSTATE[08006] PRIVATE\n")
		default:
			t.Error("unexpected endpoint")
			w.WriteHeader(404)
		}
	}))
	defer server.Close()
	s := serviceSampler{buffer: LogBuffer{}, root: root, client: server.Client(), base: server.URL}
	if m := s.sample(time.Unix(1000, 0), true, true); m.Nginx["nginxTimeout"] != 0 {
		t.Fatal(m)
	}
	if err := os.WriteFile(path, []byte(line+line+"2026/12/26 20:20:31 [error] 21#0: *3 open() failed, client: PRIVATE, request: upstream timed out\n"), 0600); err != nil {
		t.Fatal(err)
	}
	m := s.sample(time.Unix(1030, 0), true, true)
	hit := s.buffer.Snapshot(time.Unix(1030, 0))["dockerDB"].First
	if hit.Source != "orders" || len(hit.Ports) != 1 || hit.Ports[0] != 9000 {
		t.Fatal("missing Docker attribution")
	}
	raw, _ := json.Marshal(m)
	if m.Nginx["nginxTimeout"] != 1 || m.Docker["dockerCrash"] != 1 || m.Docker["dockerMemory"] != 1 || m.Docker["dockerDB"] != 1 || m.Read != 1 || strings.Join(m.Containers, ",") != "orders" || strings.Contains(string(raw), "PRIVATE") {
		t.Fatal(string(raw))
	}
	if next := s.sample(time.Unix(1060, 0), true, true); next.Docker["dockerCrash"] != 1 || next.Nginx["nginxTimeout"] != 1 {
		t.Fatal(next)
	}
	if next := s.sample(time.Unix(1330, 0), true, true); next.Docker["dockerCrash"] != 0 || next.Nginx["nginxTimeout"] != 0 || len(next.Containers) > 0 {
		t.Fatal(next)
	}
	if next := s.sample(time.Unix(1360, 0), false, false); next.Docker != nil || next.Nginx != nil {
		t.Fatal(next)
	}
}
