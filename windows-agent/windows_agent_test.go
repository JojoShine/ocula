package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRates(t *testing.T) {
	now := time.Now()
	old := counters{at: now, idle: 140, kernel: 200, user: 10, nic: 1, rx: 10, tx: 20}
	cur := counters{at: now.Add(time.Second), idle: 200, kernel: 280, user: 30, nic: 1, rx: 70, tx: 90}
	v := map[string]float64{}
	rates(v, old, cur)
	if v["cpuPct"] != 40 || v["rxBps"] != 60 || v["txBps"] != 70 {
		t.Fatal(v)
	}
	v = map[string]float64{}
	rates(v, counters{}, cur)
	if len(v) != 0 {
		t.Fatal(v)
	}
	cur.kernel = 0
	cur.nic = 2
	rates(v, old, cur)
	if len(v) != 1 {
		t.Fatal("invalid rates", v)
	}
}

func TestMinimalEvent(t *testing.T) {
	e, ok := parseEvent(`<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="Example"/><EventID>4625</EventID><TimeCreated SystemTime="2026-12-27T00:11:22.1234567Z"/></System><EventData><Data>secret</Data></EventData></Event>`)
	b, _ := json.Marshal(e)
	if !ok || e.ID != 4625 || e.Provider != "Example" || strings.Contains(string(b), "secret") {
		t.Fatal(e)
	}
}

const fields = "#Fields: date time cs-method cs-uri-stem cs-uri-query c-ip sc-status sc-bytes\r\n"
const row = "2026-12-27 01:02:03 GET /api/user/12345 token=secret 192.0.2.3 200 188\r\n"
const token = "test-credential-only"

func fixture(t *testing.T, h http.HandlerFunc) (*agent, string) {
	t.Helper()
	dir := t.TempDir()
	server := httptest.NewTLSServer(h)
	t.Cleanup(server.Close)
	a, err := newAgent(config{Server: server.URL + "/ocula", Token: token, IIS: map[string]string{"demo": dir}, Events: true}, dir)
	if err != nil {
		t.Fatal(err)
	}
	a.client.Transport = server.Client().Transport
	if err = os.Mkdir(a.stateDir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "u_ex261227.log")
	if err = os.WriteFile(path, []byte(fields+row), 0600); err != nil {
		t.Fatal(err)
	}
	return a, path
}

func TestIISRetryAndRotation(t *testing.T) {
	var first string
	calls := 0
	a, path := fixture(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/ocula/api/v1/ingest/batch" || r.Header.Get("Authorization") != "Bearer "+token {
			t.Error("bad endpoint")
		}
		var b struct {
			LogBatch receipt
			Events   []object
		}
		if err := json.NewDecoder(r.Body).Decode(&b); err != nil {
			t.Error(err)
			return
		}
		raw, _ := json.Marshal(b)
		if strings.Contains(string(raw), "secret") || strings.Contains(string(raw), "12345") || len(b.Events) != 1 || b.Events[0]["rawPath"] != "/api/user/{id}" {
			t.Error(string(raw))
		}
		calls++
		if calls == 1 {
			first = string(raw)
			w.WriteHeader(503)
			return
		}
		if calls == 2 && string(raw) != first {
			t.Error("retry changed")
		}
		if b.LogBatch.Seq != calls-1 {
			t.Error(b.LogBatch)
		}
		json.NewEncoder(w).Encode(object{"ok": true, "accepted": 1, "logBatch": b.LogBatch})
	})
	s := source{Path: "/iis/demo", Host: "app.example.com", StartAtEnd: true}
	if v, _ := a.verify(s); v["status"] != "verified" {
		t.Fatal(v)
	}
	if v, _ := a.verify(source{Path: "/iis/../demo"}); v["status"] == "verified" {
		t.Fatal("unsafe alias")
	}
	collect := func() error { return a.collect(context.Background(), s) }
	appendLine := func(line string) {
		f, e := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
		if e != nil {
			t.Fatal(e)
		}
		defer f.Close()
		if _, e = f.WriteString(line); e != nil {
			t.Fatal(e)
		}
	}
	if err := collect(); err != nil || calls != 0 {
		t.Fatal(err, calls)
	}
	appendLine(row[:10])
	if err := collect(); err != nil || calls != 0 {
		t.Fatal(err, calls)
	}
	appendLine(row[10:])
	if err := collect(); err == nil {
		t.Fatal("expected retry")
	}
	appendLine(row)
	for i := 0; i < 2; i++ {
		if err := collect(); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(filepath.Dir(path), "u_ex261228.log"), []byte(fields+row), 0600); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if err := collect(); err != nil {
			t.Fatal(err)
		}
	}
	if calls != 4 || a.confirmed != 3 {
		t.Fatal(calls, a.confirmed)
	}
}

func TestPolicyAndRedirect(t *testing.T) {
	count := 0
	a, _ := fixture(t, func(w http.ResponseWriter, r *http.Request) {
		count++
		var req struct {
			Mode  string
			Stats struct{ Host *snapshot }
		}
		json.NewDecoder(r.Body).Decode(&req)
		if r.URL.Path != "/ocula/api/v1/agents/heartbeat" || req.Mode != "unified" {
			t.Error("wrong mode")
		}
		if (req.Stats.Host != nil) != (count == 2) {
			t.Error("wrong sample", count)
		}
		if count == 2 && req.Stats.Host.Events["failedLogons"] == nil {
			t.Error("missing events")
		}
		if count == 3 {
			http.Redirect(w, r, "/leak", 307)
			return
		}
		fmt.Fprintf(w, `{"ok":true,"policy":{"host":%t,"security":true,"network":true}}`, count == 1)
	})
	sample := func(c counters, _ net.IP) (*snapshot, counters) { return &snapshot{OSID: "windows"}, c }
	events := func() summary { return summary{"failedLogons": {Count: 3}} }
	for i := 0; i < 3; i++ {
		err := a.tick(context.Background(), sample, events)
		if (err != nil) != (i == 2) || a.policy.Network {
			t.Fatal(err, a.policy)
		}
	}
	if count != 3 {
		t.Fatal("followed redirect")
	}
	if _, err := newAgent(config{Server: "http://localhost", Token: token}, t.TempDir()); err == nil {
		t.Fatal("HTTP accepted")
	}
}
