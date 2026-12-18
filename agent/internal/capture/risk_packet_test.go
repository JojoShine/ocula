package capture

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestRiskPairNeverIncludedInRegularBatch(t *testing.T) {
	for _, path := range []string{"/shop/items", "/shopping", "/shop/../other"} {
		sink := newMemorySink()
		r := NewHTTPStreamReassembler(StreamConfig{Ports: []uint16{31000}, RiskBusinessFields: true, RiskHTTPPackets: true, RawEvidenceHost: "demo.test", PassiveHTTPPaths: []string{"/shop"}}, sink)
		body := `{"orderID":"fixture123","nested":{"password":"not-for-upload"}}`
		req := fmt.Sprintf("POST %s?token=not-for-upload&item=original HTTP/1.1\r\nHost: demo.test\r\nAuthorization: Bearer not-for-upload\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", path, len(body), body)
		resp := `{"mobile":"13800138000","access_token":"not-for-upload"}`
		res := fmt.Sprintf("HTTP/1.1 200 OK\r\nSet-Cookie: sid=not-for-upload\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", len(resp), resp)
		r.ProcessPacket(buildEthIPv4TCPFrame("127.0.0.1", "127.0.0.1", 55000, 31000, 1000, 0x18, []byte(req), 0))
		r.ProcessPacket(buildEthIPv4TCPFrame("127.0.0.1", "127.0.0.1", 31000, 55000, 5000, 0x18, []byte(res), 0))
		if len(sink.events) != 1 {
			t.Fatal("missing event")
		}
		e := sink.events[0]
		if (path == "/shop/items") != e.HasPacket || e.HasPacket != (e.Packet != nil) {
			t.Fatal("scope")
		}
		if !e.HasPacket {
			continue
		}
		b, _ := json.Marshal(e.Packet)
		if strings.Contains(string(b), "not-for-upload") || !strings.Contains(string(b), "fixture123") || !strings.Contains(string(b), "13800138000") {
			t.Fatal("credential filter or pair failed")
		}
		b, _ = json.Marshal(e)
		if strings.Contains(string(b), "fixture123") || strings.Contains(string(b), "13800138000") || strings.Contains(string(b), "not-for-upload") {
			var m map[string]json.RawMessage
			json.Unmarshal(b, &m)
			for k, v := range m {
				for _, sample := range []string{"fixture123", "13800138000", "not-for-upload"} {
					if strings.Contains(string(v), sample) {
						t.Error("unrequested value in", k)
					}
				}
			}
		}
	}
}
func TestPacketRejectsOpaqueAndPartialBodies(t *testing.T) {
	for _, s := range []string{"truncated", `{"bad":`, `"free text"`, strings.Repeat("x", 65537)} {
		if b, ok := packetFields(s, false); ok || b != "" {
			t.Fatal("unparsed data retained")
		}
	}
}

func TestScopedChecksDoNotRetainSecrets(t *testing.T) {
	for _, tt := range []struct {
		input string
		form  bool
		want  string
	}{
		{`{"password":"123456","openid":"opaque","cookie":"secret"}`, false, "common"},
		{`new_password=Z5v39&token=secret`, true, "short"},
		{`{"nested":{"pwd":"Z5v39Lz+Q!!"}}`, false, "unflagged"},
		{`{"password":"******"}`, false, "unknown"},
		{`{"passwordPolicy":true}`, false, ""},
	} {
		check := ""
		out, ok := checkedFields(tt.input, tt.form, &check)
		if !ok || check != tt.want || strings.Contains(out, "123456") || strings.Contains(out, "Z5v39") || strings.Contains(out, "secret") || strings.Contains(out, "opaque") {
			t.Fatal("unsafe assessment")
		}
	}
}
