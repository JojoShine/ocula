package guard

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestWorkerReceiptsAndLocalIsolation(t *testing.T) {
	cfg, data := fixture()
	cfg.Firewall = false
	data.Blocks = []block{{"8.8.4.4", "nginx", time.Now().Unix() + 120}}
	n := 0
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n++
		var input struct {
			Host     string
			Applied  *string
			Firewall bool
		}
		if err := json.NewDecoder(r.Body).Decode(&input); err != nil || input.Host != cfg.Host || input.Firewall ||
			r.Header.Get("Authorization") != "Bearer test" || r.Method != "POST" {
			t.Error("unexpected request")
		}
		if n == 2 {
			if input.Applied == nil || *input.Applied != data.Revision {
				t.Error("missing receipt")
			}
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if input.Applied != nil {
			t.Error("unexpected receipt")
		}
		if n == 3 {
			data.Blocks = []block{}
		}
		if n == 4 {
			data.Host = "other.test"
		}
		if err := json.NewEncoder(w).Encode(data); err != nil {
			t.Error(err)
		}
	}))
	defer server.Close()
	dir := t.TempDir()
	w := worker{profile: "shop", dir: dir, client: server.Client(), endpoint: server.URL, cfg: cfg, token: "test"}
	other := filepath.Join(dir, "unrelated")
	if err := os.WriteFile(other, []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := w.sync(ctx); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 4 {
		t.Fatal(entries, err)
	}
	if w.sync(ctx) == nil || w.applied != nil {
		t.Fatal("acknowledged a rejected request")
	}
	if err := w.sync(ctx); err != nil {
		t.Fatal(err)
	}
	entries, err = os.ReadDir(dir)
	if err != nil || len(entries) != 1 || entries[0].Name() != "unrelated" {
		t.Fatal(entries, err)
	}
	w.last = time.Now().Add(-time.Minute)
	if w.sync(ctx) == nil || w.applied != nil {
		t.Fatal("acknowledged another site")
	}
}

func TestFirewallFailureLeavesNginxReceiptAndRecovers(t *testing.T) {
	cfg, data := fixture()
	data.Blocks = []block{{"8.8.4.4", "both", time.Now().Unix() + 120}}
	type receipt struct {
		Firewall      bool
		FirewallIssue string
		NginxApplied  string
		Applied       string
	}
	reports := make(chan receipt, 1)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var in receipt
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			t.Error(err)
		}
		reports <- in
		if err := json.NewEncoder(w).Encode(data); err != nil {
			t.Error(err)
		}
	}))
	defer server.Close()
	var failure error
	w := worker{profile: "shop", dir: t.TempDir(), client: server.Client(), endpoint: server.URL, cfg: cfg,
		firewall: func(_ context.Context, _ string, _ policy, checkOnly bool) error {
			if checkOnly {
				t.Error("active lease was only checked")
			}
			return failure
		}}
	want := receipt{FirewallIssue: "checking"}
	for _, tc := range []struct {
		err    error
		reason string
	}{
		{errBinary, "binary"}, {errCheck, "check"}, {invalid, "helper"}, {errApply, "apply"}, {nil, ""}, {nil, ""},
	} {
		failure = tc.err
		if err := w.sync(context.Background()); (err == nil) != (failure == nil) {
			t.Fatal(err)
		}
		if got := <-reports; got != want {
			t.Fatalf("got %+v, want %+v", got, want)
		}
		if entries, err := os.ReadDir(w.dir); err != nil || len(entries) != 3 {
			t.Fatal("missing Nginx markers", err)
		}
		if tc.err != nil {
			want = receipt{FirewallIssue: tc.reason, NginxApplied: data.Revision}
		} else {
			want = receipt{Firewall: true, Applied: data.Revision}
		}
	}
}

func TestGuardChainRequiresSourceDrop(t *testing.T) {
	if !dropsFrom([]byte("ip saddr @deny4 drop\n"), "deny4") {
		t.Fatal("missed drop")
	}
	for _, line := range []string{"ip saddr @deny4_other drop", "ip daddr @deny4 drop", "ip saddr @deny4 accept"} {
		if dropsFrom([]byte(line), "deny4") {
			t.Fatal(line)
		}
	}
}
