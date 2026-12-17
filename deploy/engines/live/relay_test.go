package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestProjection(t *testing.T) {
	c := config{Host: "example.test", Port: 80, Address: "192.0.2.1", Paths: []string{"/store"}}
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
