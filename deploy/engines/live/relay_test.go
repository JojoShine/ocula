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
	s, reason := project(e, c)
	b, err := json.Marshal(s)
	if err != nil || reason != "" || s.Alert.SID != 101 || s.Timestamp != "2026-01-01T02:00:00.000123Z" || strings.Contains(string(b), "private") || strings.Contains(string(b), "product") || strings.Contains(string(b), c.Address) {
		t.Fatal("invalid projection")
	}
	for _, p := range []string{"/store2", "/store/../user", "/store/%2e%2e", "https://example.test/store"} {
		e.HTTP.URL = p
		if _, reason := project(e, c); reason == "" {
			t.Fatal("scope mismatch")
		}
	}
	e.HTTP.URL = "/store"
	e.HTTP.Host = "other.test"
	if _, reason := project(e, c); reason == "" {
		t.Fatal("wrong host")
	}
	e.HTTP.Host = c.Host
	e.TargetPort = 8080
	if _, reason := project(e, c); reason == "" {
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
		if out, reason := project(e, c); (reason == "") != tc.want || reason == "" && out.Port != tc.port {
			t.Errorf("scope mismatch %+v", tc)
		}
	}
	c.Routes[0].Dedicated = false
	if c.valid() {
		t.Fatal("implicit root scope")
	}
}

func TestFilterReasons(t *testing.T) {
	c := config{Routes: []route{
		{Address: "127.0.0.1", Port: 3188, Host: "one.test", Paths: []string{"/api"}},
		{Address: "127.0.0.1", Port: 3188, Host: "two.test", Paths: []string{"/public"}},
		{Address: "127.0.0.1", Port: 3200, Host: "one.test", Paths: []string{"/ocula"}},
	}}
	e := event{Kind: "alert", Timestamp: "2026-12-26T10:00:00.123456+0800", Dst: "127.0.0.1", TargetPort: 3188}
	e.Alert.SID, e.Alert.Severity = 1, 2
	check := func(want string) {
		t.Helper()
		out, reason := project(e, c)
		if reason != want || (out.Kind == "alert") != (want == "") {
			t.Fatalf("expected %q, got %q", want, reason)
		}
	}
	check("protocol")
	e.HTTP.Host, e.HTTP.URL = "other.test", "/public"
	check("domain")
	e.HTTP.Host = "one.test"
	check("path")
	e.HTTP.Host = "two.test"
	check("")
	e.HTTP.URL = "/public/../private"
	check("path")
	e.TargetPort = 5000
	check("port")
	e.Dst = "192.0.2.1"
	check("address")
	e.Dst, e.TargetPort, e.HTTP.URL, e.Timestamp = "127.0.0.1", 3188, "/public", "bad"
	check("invalid")
}

func TestClientObservationDoesNotEnqueueAnotherAlert(t *testing.T) {
	c := config{route: route{Host: "example.test", Port: 3200, Address: "127.0.0.1", Paths: []string{"/ocula"}}}
	e := event{Kind: "alert", Timestamp: "2026-12-26T10:00:00Z", Dst: "127.0.0.1", TargetPort: 3200}
	e.HTTP.Host, e.HTTP.URL = c.Host, "/ocula/api/v1/external-alerts"
	for _, id := range []int{2024897, 2060251, 2060252} {
		e.Alert.SID, e.Alert.Severity = id, 3
		if out, reason := project(e, c); reason != "client" || out.Kind != "" {
			t.Fatal("client observation forwarded")
		}
		e.Alert.Severity = 1
		if _, reason := project(e, c); reason != "" {
			t.Fatal("high severity suppressed")
		}
	}
	e.Alert.SID, e.Alert.Severity = 103, 3
	if _, reason := project(e, c); reason != "" {
		t.Fatal("unrelated signature suppressed")
	}
}
