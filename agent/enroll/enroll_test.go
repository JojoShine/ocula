package enroll

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func bundle(server string, certs ...[]byte) *Trust {
	t := &Trust{Server: server}
	h := sha256.New()
	for _, der := range certs {
		h.Write(der)
		t.Certs = append(t.Certs, base64.StdEncoding.EncodeToString(der))
	}
	t.SHA256 = fmt.Sprintf("%x", h.Sum(nil))
	return t
}

func TestExchangeTLSAndRotation(t *testing.T) {
	token := "ocula_agt_" + strings.Repeat("a", 48)
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ocula/api/v1/agents/enrollment/exchange":
			var data map[string]string
			if r.Method != "POST" || json.NewDecoder(r.Body).Decode(&data) != nil || !strings.HasPrefix(data["code"], Prefix) || data["platform"] != runtime.GOOS {
				t.Error("invalid redemption")
			}
			fmt.Fprintf(w, `{"ok":true,"token":%q}`, token)
		case "/ocula/api/v1/agents/heartbeat":
			fmt.Fprint(w, r.Header.Get("X-Ocula-Trust"))
		default:
			http.Redirect(w, r, "/ocula/api/v1/agents/enrollment/exchange", 307)
		}
	}))
	defer s.Close()
	server := s.URL + "/ocula"
	cert := s.Certificate().Raw
	trust := bundle(server, cert)
	c := Code{Server: server, Platform: runtime.GOOS, Mode: "proxy", Key: strings.Repeat("a", 43), Expires: time.Now().Add(time.Minute).UnixMilli(), Trust: trust}
	if runtime.GOOS == "windows" {
		c.Mode = "unified"
	}
	encode := func(c Code) string {
		b, err := json.Marshal(c)
		if err != nil {
			t.Fatal(err)
		}
		return Prefix + base64.RawURLEncoding.EncodeToString(b)
	}
	if _, result, err := Exchange(context.Background(), encode(c)); err != nil || result != token {
		t.Fatal("registration failed", err)
	}
	for _, change := range []func(*Code){
		func(c *Code) { c.Platform = "wrong" }, func(c *Code) { c.Server = "http://localhost" }, func(c *Code) { c.Expires = 1 }, func(c *Code) { c.Trust = nil }, func(c *Code) { c.Trust = &Trust{Server: server, Certs: trust.Certs, SHA256: "wrong"} }, func(c *Code) { c.Server = s.URL; c.Trust = bundle(s.URL, cert) },
	} {
		bad := c
		change(&bad)
		if _, _, err := Exchange(context.Background(), encode(bad)); err == nil {
			t.Error("accepted invalid registration or redirect")
		}
	}
	file := filepath.Join(t.TempDir(), "state")
	client, err := Client(server, trust, file, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseIdleConnections()
	pulse := func(client *http.Client, want string) *http.Response {
		res, err := client.Post(server+"/api/v1/agents/heartbeat", "application/json", nil)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		if res.Request.Header.Get("Authorization") != "" {
			t.Fatal("unexpected credentials")
		}
		var got string
		if _, err := fmt.Fscan(res.Body, &got); err != nil || got != want {
			t.Fatalf("bad digest %s %v", got, err)
		}
		return res
	}
	resp := pulse(client, trust.SHA256)
	if err := Rotate(client, resp, bundle(s.URL, cert)); err == nil {
		t.Fatal("invalid target accepted")
	}
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	root := &x509.Certificate{BasicConstraintsValid: true, IsCA: true, SerialNumber: big.NewInt(2), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	other, err := x509.CreateCertificate(rand.Reader, root, root, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	if err := Rotate(client, resp, bundle(server, other)); err == nil {
		t.Fatal("accepted bundle unable to verify live server")
	}
	if err := Rotate(client, &http.Response{}, bundle(server, cert, other)); err == nil {
		t.Fatal("unauthenticated update")
	}
	next := bundle(server, cert, other)
	if err := Rotate(client, resp, next); err != nil {
		t.Fatal(err)
	}
	pulse(client, next.SHA256)
	if info, err := os.Stat(file); err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("state permissions")
	}
	reloaded, err := Client(server, trust, file, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer reloaded.CloseIdleConnections()
	if err := Rotate(reloaded, pulse(reloaded, next.SHA256), trust); err != nil {
		t.Fatal(err)
	}
	pulse(reloaded, trust.SHA256)
}
