package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestProjection(t *testing.T) {
	c := config{route: route{Host: "example.test", Port: 80, Address: "192.0.2.1", Paths: []string{"/store"}}}
	var e event
	if err := json.Unmarshal([]byte(`{"event_type":"alert","timestamp":"2026-01-01T10:00:00.000123+0800","dest_ip":"192.0.2.1","dest_port":80,"flow_id":5,"alert":{"signature_id":101,"severity":2},"http":{"hostname":"example.test","url":"/store/product?secret=private","http_method":"GET","status":200},"payload":"private"}`), &e); err != nil {
		t.Fatal(err)
	}
	s, ok := project(e, c)
	b, err := json.Marshal(s)
	if err != nil || !ok || s.Alert.SID != 101 || s.Timestamp != "2026-01-01T02:00:00.000123Z" || strings.Contains(string(b), "private") || strings.Contains(string(b), "product") || strings.Contains(string(b), c.Address) {
		t.Fatal("invalid projection")
	}
	for _, p := range []string{"/store2", "/store/../user", "/store/%2e%2e", "https://example.test/store"} {
		e.HTTP.URL = p
		if _, ok := project(e, c); ok {
			t.Fatal("scope mismatch")
		}
	}
	e.HTTP.URL = "/store"
	e.HTTP.Host = "other.test"
	if _, ok := project(e, c); ok {
		t.Fatal("wrong host")
	}
	e.HTTP.Host = c.Host
	e.TargetPort = 8080
	if _, ok := project(e, c); ok {
		t.Fatal("wrong port")
	}
}

func TestEndpoint(t *testing.T) {
	for _, test := range []struct{ server, base, want string }{
		{"192.0.2.1", "", "https://192.0.2.1/api/v1/external-alerts?provider=suricata"},
		{"console.example.test", "/ocula", "https://console.example.test/ocula/api/v1/external-alerts?provider=suricata"},
		{"a@evil.test", "", ""}, {"host", "/../redirect", ""},
	} {
		if endpointFor(config{Server: test.server, Base: test.base}) != test.want {
			t.Fatal("endpoint mismatch")
		}
	}
}

func TestRouteIsolation(t *testing.T) {
	var c config
	if err := json.Unmarshal([]byte(`{"Server":"example.test","Routes":[
		{"Address":"127.0.0.1","Port":31012,"Host":"shop.test","Paths":["/"],"Dedicated":true},
		{"Address":"127.0.0.1","Port":31002,"Host":"shop.test","Paths":["/custom-app"]},
		{"Address":"192.0.2.3","Port":6002,"Host":"other.test","Paths":["/api"]}]}`), &c); err != nil {
		t.Fatal(err)
	}
	if !c.valid() {
		t.Fatal("valid scopes rejected")
	}
	e := event{Kind: "alert", Timestamp: "2026-01-01T10:00:00.000123+0800"}
	e.Alert.SID, e.Alert.Severity = 100, 2
	for _, tc := range []struct {
		addr       string
		port       int
		host, path string
		want       bool
	}{
		{"127.0.0.1", 31012, "shop.test", "/auth", true},
		{"127.0.0.1", 31012, "shop.test", "/", true},
		{"127.0.0.1", 31012, "shop.test", "/a/../b", false},
		{"127.0.0.1", 31012, "other.test", "/auth", false},
		{"127.0.0.1", 31002, "shop.test", "/api", false},
		{"127.0.0.1", 31002, "shop.test", "/custom-app/v1", true},
		{"192.0.2.3", 6002, "other.test:443", "/api/login", true},
		{"127.0.0.1", 6002, "other.test", "/api/login", false},
		{"192.0.2.3", 6002, "other.test", "/api2", false},
	} {
		e.Dst, e.TargetPort, e.HTTP.Host, e.HTTP.URL = tc.addr, tc.port, tc.host, tc.path
		if out, ok := project(e, c); ok != tc.want || ok && out.Port != tc.port {
			t.Errorf("scope mismatch %+v", tc)
		}
	}
	c.Routes[0].Dedicated = false
	if c.valid() {
		t.Fatal("implicit root scope")
	}
}
