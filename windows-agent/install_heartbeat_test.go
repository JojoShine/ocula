package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ocula/agent/enroll"
)

func TestInstallationHeartbeat(t *testing.T) {
	for _, tc := range []struct {
		status int
		body   string
		code   uint32
	}{
		{200, `{"ok":true,"policy":{"host":true}}`, 0},
		{200, `{"ok":true}`, verifyReceipt},
		{200, `{"ok":false,"policy":{"host":true}}`, verifyReceipt},
		{200, "<html>", verifyReceipt},
		{401, "", verifyUnauthorized}, {403, "", verifyForbidden}, {404, "", verifyPath}, {503, "", verifyHTTP},
	} {
		t.Run(fmt.Sprint(tc.status, tc.body), func(t *testing.T) {
			a, _ := fixture(t, func(w http.ResponseWriter, r *http.Request) {
				var b struct {
					Mode, Version string
					Stats         struct{ Platform string }
				}
				if r.Method != "POST" || r.URL.Path != "/ocula/api/v1/agents/heartbeat" || r.Header.Get("Authorization") != "Bearer "+token || json.NewDecoder(r.Body).Decode(&b) != nil || b.Mode != "unified" || b.Version != version || b.Stats.Platform != "windows" {
					t.Error("unexpected installation heartbeat")
				}
				w.WriteHeader(tc.status)
				fmt.Fprint(w, tc.body)
			})
			_, _, err := a.heartbeat(context.Background(), nil, nil)
			if got := verificationCode(err); got != tc.code {
				t.Fatalf("got %d, want %d", got, tc.code)
			}
			if err != nil && strings.Contains(err.Error(), token) {
				t.Fatal("leaked token")
			}
		})
	}
	if verificationCode(context.DeadlineExceeded) != verifyTimeout {
		t.Fatal("missing timeout diagnosis")
	}
}

func TestConsoleProfileTrust(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(1), IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, leaf, leaf, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"ok":true,"policy":{"host":true}}`)
	}))
	s.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	s.StartTLS()
	defer s.Close()
	dir := t.TempDir()
	cfg := config{Server: s.URL, Token: token}
	profile := enroll.Trust{Server: s.URL, Certs: []string{base64.StdEncoding.EncodeToString(der)}, SHA256: fmt.Sprintf("%x", sha256.Sum256(der))}
	raw, err := json.Marshal(profile)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(dir, "console.ocula"), []byte(enroll.ProfilePrefix+base64.RawURLEncoding.EncodeToString(raw)), 0600); err != nil {
		t.Fatal(err)
	}
	a, err := newAgent(cfg, dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := a.heartbeat(context.Background(), nil, nil); err != nil {
		t.Fatal(err)
	}
	for _, url := range []string{"https://127.0.0.1:3443", "https://127.0.0.10", "https://other.test", "https://127.0.0.1/other"} {
		_, err := newAgent(config{Server: url, Token: token}, dir)
		if err == nil {
			t.Fatal("unexpected trust", url, err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "ca.pem"), []byte("invalid"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := newAgent(cfg, dir); err == nil {
		t.Fatal("ignored explicit ca.pem")
	}

	cfg.Server = s.URL
	a, err = newAgent(cfg, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := a.heartbeat(context.Background(), nil, nil); verificationCode(err) != verifyTLS {
		t.Fatalf("untrusted certificate: %v", err)
	}
}
