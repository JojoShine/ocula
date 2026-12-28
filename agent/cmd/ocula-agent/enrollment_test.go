package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"ocula/agent/enroll"
)

func TestInstallAgent(t *testing.T) {
	for _, ok := range []bool{true, false} {
		t.Run(fmt.Sprint(ok), func(t *testing.T) {
			token := "ocula_agt_" + strings.Repeat("1", 48)
			s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/api/v1/agents/enrollment/exchange":
					fmt.Fprintf(w, `{"ok":true,"token":"%s"}`, token)
				case "/api/v1/agents/heartbeat":
					if r.Header.Get("Authorization") != "Bearer "+token {
						t.Error("missing authentication")
					}
					fmt.Fprintf(w, `{"ok":%t,"policy":{"host":true}}`, ok)
				default:
					t.Error("unexpected endpoint")
				}
			}))
			defer s.Close()
			dir := t.TempDir()
			source, path := filepath.Join(dir, "agent.ocula"), filepath.Join(dir, "config.json")
			cert := s.Certificate().Raw
			trust := enroll.Trust{Server: s.URL, Certs: []string{base64.StdEncoding.EncodeToString(cert)}, SHA256: fmt.Sprintf("%x", sha256.Sum256(cert))}
			code := enroll.Code{Server: s.URL, Platform: runtime.GOOS, Mode: "proxy", Expires: time.Now().Add(time.Minute).UnixMilli(), Trust: &trust, Key: strings.Repeat("b", 43)}
			raw, err := json.Marshal(code)
			if err != nil {
				t.Fatal(err)
			}
			if err = os.WriteFile(source, []byte(enroll.Prefix+base64.RawURLEncoding.EncodeToString(raw)), 0600); err != nil {
				t.Fatal(err)
			}
			if err = installAgent(source, path, "", defaultConfig()); (err == nil) != ok {
				t.Fatalf("unexpected receipt %v", err)
			}
			cfg := defaultConfig()
			if err = loadConfigFile(path, &cfg); err != nil || cfg.Token != token || cfg.Server != s.URL || cfg.Trust == nil {
				t.Fatal("invalid saved configuration")
			}
			if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0600 {
				t.Fatal("configuration permissions")
			}
			if err = installAgent(source, path, "", defaultConfig()); err == nil {
				t.Error("overwrote existing configuration")
			}
			if err = configureTrust(path, &cfg); err != nil || cfg.client == nil {
				t.Fatal("profile failed", err)
			}
		})
	}
}
