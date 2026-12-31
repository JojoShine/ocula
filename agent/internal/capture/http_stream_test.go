package capture

import (
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"ocula/agent/internal/protocol"
)

// buildEthIPv4TCPFrame constructs a valid Ethernet II (+ optional 802.1Q VLAN)
// IPv4/TCP packet for cross-platform unit tests.
func buildEthIPv4TCPFrame(srcIP, dstIP string, srcPort, dstPort uint16, seq uint32, flags byte, payload []byte, vlanID uint16) []byte {
	ipTCP := buildIPv4TCP(srcIP, dstIP, srcPort, dstPort, seq, flags, payload)
	ethLen := 14
	if vlanID != 0 {
		ethLen += 4
	}
	frame := make([]byte, ethLen+len(ipTCP))
	if vlanID != 0 {
		binary.BigEndian.PutUint16(frame[12:14], 0x8100)
		binary.BigEndian.PutUint16(frame[14:16], vlanID)
		binary.BigEndian.PutUint16(frame[16:18], 0x0800)
	} else {
		binary.BigEndian.PutUint16(frame[12:14], 0x0800)
	}
	copy(frame[ethLen:], ipTCP)
	return frame
}

// buildSLLIPv4TCPFrame constructs a Linux Cooked SLL (16-byte header) IPv4/TCP packet.
func buildSLLIPv4TCPFrame(pktType uint16, srcIP, dstIP string, srcPort, dstPort uint16, seq uint32, flags byte, payload []byte) []byte {
	ipTCP := buildIPv4TCP(srcIP, dstIP, srcPort, dstPort, seq, flags, payload)
	frame := make([]byte, 16+len(ipTCP))
	binary.BigEndian.PutUint16(frame[0:2], pktType)
	binary.BigEndian.PutUint16(frame[2:4], 772) // ARPHRD_LOOPBACK
	binary.BigEndian.PutUint16(frame[14:16], 0x0800)
	copy(frame[16:], ipTCP)
	return frame
}

func buildIPv4TCP(srcIP, dstIP string, srcPort, dstPort uint16, seq uint32, flags byte, payload []byte) []byte {
	totalLen := 20 + 20 + len(payload)
	buf := make([]byte, totalLen)
	// IPv4 header (20 bytes)
	buf[0] = 0x45 // version=4, IHL=5 (20 bytes)
	binary.BigEndian.PutUint16(buf[2:4], uint16(totalLen))
	buf[8] = 64 // TTL
	buf[9] = 6  // TCP
	copy(buf[12:16], net.ParseIP(srcIP).To4())
	copy(buf[16:20], net.ParseIP(dstIP).To4())

	// TCP header (20 bytes)
	tcp := buf[20:]
	binary.BigEndian.PutUint16(tcp[0:2], srcPort)
	binary.BigEndian.PutUint16(tcp[2:4], dstPort)
	binary.BigEndian.PutUint32(tcp[4:8], seq)
	tcp[12] = 0x50 // data offset = 5 (20 bytes)
	tcp[13] = flags
	binary.BigEndian.PutUint16(tcp[14:16], 65535)
	copy(tcp[20:], payload)
	return buf
}

func gzipBytes(t *testing.T, raw []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	if _, err := gw.Write(raw); err != nil {
		t.Fatalf("gzip write: %v", err)
	}
	if err := gw.Close(); err != nil {
		t.Fatalf("gzip close: %v", err)
	}
	return buf.Bytes()
}

func TestHTTPStreamReassemblerSkipsOculaSubpathReports(t *testing.T) {
	sink := newMemorySink()
	reassembler := NewHTTPStreamReassembler(StreamConfig{
		Ports:         []uint16{3200},
		OculaBasePath: "/ocula",
	}, sink)
	paths := []string{
		"/api/v1/ingest/batch",
		"/ocula/api/v1/ingest/batch",
		"/ocula/api/v1/agents/heartbeat",
		"/ocula/api/v1/agents/log-evidence",
		"/api/v1/agents/log-evidence",
		"/ocula/api/v1/ip-guard/sync",
		"/api/v1/ip-guard/sync",
		"/other/api/v1/ingest/batch",
	}
	for i, path := range paths {
		clientPort := 55000 + uint16(i)
		req := fmt.Sprintf("POST %s HTTP/1.1\r\nHost: console.example.test\r\nContent-Length: 0\r\n\r\n", path)
		res := "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
		reassembler.ProcessPacket(buildEthIPv4TCPFrame("127.0.0.1", "127.0.0.1", clientPort, 3200, 1000, 0x18, []byte(req), 0))
		reassembler.ProcessPacket(buildEthIPv4TCPFrame("127.0.0.1", "127.0.0.1", 3200, clientPort, 5000, 0x18, []byte(res), 0))
	}
	if len(sink.events) != 1 || sink.events[0].RawPath != "/other/api/v1/ingest/batch" {
		t.Fatalf("expected only the unrelated request to be captured, got %d events", len(sink.events))
	}
}

func TestHTTPStreamReassemblerLabelsPasswordOnPlaintextHop(t *testing.T) {
	for _, row := range []struct{ client, server, scope string }{
		{"127.0.0.1", "127.0.0.1", "loopback"},
		{"192.0.2.10", "192.0.2.11", "non_loopback"},
	} {
		sink := newMemorySink()
		reassembler := NewHTTPStreamReassembler(StreamConfig{Ports: []uint16{3218}}, sink)
		body := `{"password":"Fixture-only-secret123!"}`
		req := fmt.Sprintf("POST /surveys/api/auth/login HTTP/1.1\r\nHost: fixture.example\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
		res := "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
		reassembler.ProcessPacket(buildEthIPv4TCPFrame(row.client, row.server, 55000, 3218, 1000, 0x18, []byte(req), 0))
		reassembler.ProcessPacket(buildEthIPv4TCPFrame(row.server, row.client, 3218, 55000, 5000, 0x18, []byte(res), 0))
		if len(sink.events) != 1 {
			t.Fatalf("expected one captured login, got %d", len(sink.events))
		}
		hop := sink.events[0].PlaintextHTTP
		if hop == nil || hop.Scope != row.scope || hop.DestinationPort != 3218 || sink.events[0].EphemeralRaw != nil {
			t.Fatalf("expected sanitized %s HTTP hop metadata, got %+v", row.scope, hop)
		}
	}
}

func TestHTTPStreamReassemblerKeepsRawEvidenceOnlyForConfiguredHost(t *testing.T) {
	cases := []struct {
		name, host, forwarded string
		enabled, expected     bool
	}{
		{"exact match", "tbtparent.me", "", true, true},
		{"case and port", "TBTPARENT.ME:443", "tbtparent.me", true, true},
		{"other site", "other.example", "", true, false},
		{"forwarded host cannot change scope", "other.example", "tbtparent.me", true, false},
		{"conflicting forwarded host", "tbtparent.me", "other.example", true, false},
		{"subdomain", "other.tbtparent.me", "", true, false},
		{"disabled master switch", "tbtparent.me", "", false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sink := newMemorySink()
			reassembler := NewHTTPStreamReassembler(StreamConfig{
				Ports: []uint16{31000}, IncludeEphemeralRaw: tc.enabled, RawEvidenceHost: "tbtparent.me",
			}, sink)
			headers := "Host: " + tc.host + "\r\n"
			if tc.forwarded != "" {
				headers += "X-Forwarded-Host: " + tc.forwarded + "\r\n"
			}
			req := "GET /fixture HTTP/1.1\r\n" + headers + "\r\n"
			body := `{"mobile":"13800138000"}`
			res := fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
			reassembler.ProcessPacket(buildEthIPv4TCPFrame("127.0.0.1", "127.0.0.1", 55000, 31000, 1000, 0x18, []byte(req), 0))
			reassembler.ProcessPacket(buildEthIPv4TCPFrame("127.0.0.1", "127.0.0.1", 31000, 55000, 5000, 0x18, []byte(res), 0))
			if len(sink.events) != 1 || len(sink.events[0].Findings) == 0 {
				t.Fatalf("expected one masked event with findings, got %d events", len(sink.events))
			}
			if hasRaw := sink.events[0].EphemeralRaw != nil; hasRaw != tc.expected {
				t.Fatalf("contains raw evidence: %t, want %t", hasRaw, tc.expected)
			}
		})
	}
}

func TestHTTPStreamReassemblerDedupFragmentGzipPhoneAndJSONEcho(t *testing.T) {
	sink := newMemorySink()
	reassembler := NewHTTPStreamReassembler(StreamConfig{
		Ports:               []uint16{31012},
		Salt:                "test-salt",
		IncludeEphemeralRaw: false, // verify zero plaintext leak in serialized IngestEvent
	}, sink)

	rawReq := strings.Join([]string{
		"POST /api/v1/users/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E HTTP/1.1",
		"Host: app.example.com",
		"X-Forwarded-For: 203.0.113.42, 127.0.0.1",
		"Content-Type: application/json",
		"Content-Length: 48",
		"",
		`{"mobile":"13800138000","note":"<script>x</script>"}`,
	}, "\r\n")
	// Fix exact Content-Length
	reqBody := `{"mobile":"13800138000","note":"<script>x</script>"}`
	rawReq = fmt.Sprintf(
		"POST /api/v1/users/search?q=%%3Cscript%%3Ealert(1)%%3C%%2Fscript%%3E HTTP/1.1\r\n"+
			"Host: app.example.com\r\n"+
			"X-Forwarded-For: 203.0.113.42, 127.0.0.1\r\n"+
			"Content-Type: application/json\r\n"+
			"Content-Length: %d\r\n\r\n%s",
		len(reqBody), reqBody,
	)

	respJSON := `{"code":0,"mobile":"13800138000","echo":"<script>alert(1)</script>"}`
	gzRespBody := gzipBytes(t, []byte(respJSON))
	rawRespHeader := fmt.Sprintf(
		"HTTP/1.1 200 OK\r\n"+
			"Content-Type: application/json; charset=utf-8\r\n"+
			"Content-Encoding: gzip\r\n"+
			"Content-Length: %d\r\n\r\n",
		len(gzRespBody),
	)
	rawResp := append([]byte(rawRespHeader), gzRespBody...)

	// 1. Send TCP SYN (with loopback duplicate)
	syn := buildEthIPv4TCPFrame("127.0.0.1", "127.0.0.1", 54321, 31012, 1000, 0x02, nil, 0)
	reassembler.ProcessPacket(syn)
	reassembler.ProcessPacket(syn)

	// 2. Fragment request into 2 TCP segments and feed EACH segment TWICE (simulating Linux lo OUTGOING+INCOMING)
	splitReq := len(rawReq) / 2
	reqSeg1 := buildEthIPv4TCPFrame("127.0.0.1", "127.0.0.1", 54321, 31012, 1001, 0x18, []byte(rawReq[:splitReq]), 0)
	reqSeg2 := buildEthIPv4TCPFrame("127.0.0.1", "127.0.0.1", 54321, 31012, 1001+uint32(splitReq), 0x18, []byte(rawReq[splitReq:]), 0)
	reassembler.ProcessPacket(reqSeg1)
	reassembler.ProcessPacket(reqSeg1) // duplicate loopback frame
	reassembler.ProcessPacket(reqSeg2)
	reassembler.ProcessPacket(reqSeg2) // duplicate loopback frame

	// 3. Fragment gzipped response into 2 TCP segments and feed EACH segment TWICE
	splitResp := len(rawResp) / 2
	respSeg1 := buildEthIPv4TCPFrame("127.0.0.1", "127.0.0.1", 31012, 54321, 5000, 0x18, rawResp[:splitResp], 0)
	respSeg2 := buildEthIPv4TCPFrame("127.0.0.1", "127.0.0.1", 31012, 54321, 5000+uint32(splitResp), 0x18, rawResp[splitResp:], 0)
	reassembler.ProcessPacket(respSeg1)
	reassembler.ProcessPacket(respSeg1) // duplicate loopback frame
	reassembler.ProcessPacket(respSeg2)
	reassembler.ProcessPacket(respSeg2) // duplicate loopback frame

	// Verify exact deduplication: only 1 event emitted.
	sink.mu.Lock()
	count := len(sink.events)
	var ev protocol.IngestEvent
	if count > 0 {
		ev = sink.events[0]
	}
	sink.mu.Unlock()

	if count != 1 {
		t.Fatalf("expected exactly 1 deduplicated IngestEvent, got %d", count)
	}
	if ev.Host != "app.example.com" || ev.Method != "POST" || ev.StatusCode != 200 {
		t.Fatalf("unexpected event metadata: host=%q method=%q status=%d", ev.Host, ev.Method, ev.StatusCode)
	}
	if ev.SourceIP != "203.0.113.42" {
		t.Fatalf("expected SourceIP from X-Forwarded-For, got %q", ev.SourceIP)
	}

	// Verify sensitive findings (cn_phone in request and gzipped response)
	foundReqPhone, foundRespPhone := false, false
	for _, f := range ev.Findings {
		if f.DataType == protocol.DataTypeCNPhone && f.Direction == protocol.DirectionRequestBody && f.MaskedSample == "138****8000" {
			foundReqPhone = true
		}
		if f.DataType == protocol.DataTypeCNPhone && f.Direction == protocol.DirectionResponseBody && f.MaskedSample == "138****8000" {
			foundRespPhone = true
		}
	}
	if !foundReqPhone || !foundRespPhone {
		t.Fatalf("expected cn_phone findings in request & gzipped response, got %+v", ev.Findings)
	}

	// JSON echo is not evidence of HTML reflection.
	foundXSSPayload, foundXSSReflected := false, false
	for _, s := range ev.SecuritySignals {
		if s.SignalType == protocol.SignalXSSPayload {
			foundXSSPayload = true
		}
		if s.SignalType == protocol.SignalXSSReflected {
			foundXSSReflected = true
		}
	}
	if !foundXSSPayload || foundXSSReflected {
		t.Fatalf("expected only xss_payload for JSON, got %+v", ev.SecuritySignals)
	}

	// Verify zero plaintext leakage in serialized JSON
	serialized, err := json.Marshal(ev)
	if err != nil {
		t.Fatalf("marshal event: %v", err)
	}
	if strings.Contains(string(serialized), "13800138000") {
		t.Fatalf("plaintext phone leaked in IngestEvent JSON: %s", string(serialized))
	}
}

func TestHTTPStreamSLLChunkedVLANBinaryAndCleanup(t *testing.T) {
	sink := newMemorySink()
	reassembler := NewHTTPStreamReassembler(StreamConfig{
		Ports:       []uint16{8080},
		IdleTimeout: 15 * time.Second,
	}, sink)

	// 1. Non-whitelisted port (9999) must be ignored
	ignoredReq := []byte("GET /ignored HTTP/1.1\r\nHost: x\r\n\r\n")
	reassembler.ProcessPacket(buildEthIPv4TCPFrame("10.0.0.1", "10.0.0.2", 40001, 9999, 1, 0x18, ignoredReq, 0))
	if reassembler.ActiveFlows() != 0 {
		t.Fatalf("expected 0 flows for non-whitelisted port, got %d", reassembler.ActiveFlows())
	}

	// 2. Linux Cooked SLL frame + chunked HTTP response + binary image skip
	req1 := []byte("GET /api/v1/chunked HTTP/1.1\r\nHost: svc.local\r\n\r\n")
	chunkPayload := `{"email":"alice@example.com"}`
	resp1 := []byte(fmt.Sprintf(
		"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n%x\r\n%s\r\n0\r\n\r\n",
		len(chunkPayload), chunkPayload,
	))
	reassembler.ProcessPacket(buildSLLIPv4TCPFrame(4, "127.0.0.1", "127.0.0.1", 50001, 8080, 10, 0x18, req1))
	reassembler.ProcessPacket(buildSLLIPv4TCPFrame(0, "127.0.0.1", "127.0.0.1", 8080, 50001, 20, 0x18, resp1))

	// 3. 802.1Q VLAN frame with binary image/png response (body skipped)
	req2 := []byte("GET /logo.png HTTP/1.1\r\nHost: svc.local\r\n\r\n")
	imgBody := []byte("13800138000_binary_png_data")
	resp2 := append([]byte(fmt.Sprintf(
		"HTTP/1.1 200 OK\r\nContent-Type: image/png\r\nContent-Length: %d\r\n\r\n", len(imgBody),
	)), imgBody...)
	reassembler.ProcessPacket(buildEthIPv4TCPFrame("10.0.0.5", "10.0.0.8", 50002, 8080, 100, 0x18, req2, 100))
	reassembler.ProcessPacket(buildEthIPv4TCPFrame("10.0.0.8", "10.0.0.5", 8080, 50002, 200, 0x18, resp2, 100))

	sink.mu.Lock()
	events := append([]protocol.IngestEvent(nil), sink.events...)
	sink.mu.Unlock()
	if len(events) != 2 {
		t.Fatalf("expected 2 events (SLL chunked + VLAN png), got %d", len(events))
	}
	if len(events[0].Findings) != 1 || events[0].Findings[0].DataType != protocol.DataTypeEmail {
		t.Fatalf("expected email finding on SLL chunked response, got %+v", events[0].Findings)
	}
	if len(events[1].Findings) != 0 || events[1].MaskedResponseSnippet != "" || events[1].ResponseBytes != len(imgBody) {
		t.Fatalf("expected image/png body skipped with ResponseBytes=%d, got findings=%v snippet=%q bytes=%d",
			len(imgBody), events[1].Findings, events[1].MaskedResponseSnippet, events[1].ResponseBytes)
	}

	// 4. Idle cleanup (> 15s) removes tracked flows
	if reassembler.ActiveFlows() != 2 {
		t.Fatalf("expected 2 active flows before cleanup, got %d", reassembler.ActiveFlows())
	}
	removed := reassembler.Cleanup(time.Now().UTC().Add(20 * time.Second))
	if removed != 2 || reassembler.ActiveFlows() != 0 {
		t.Fatalf("expected 2 idle flows evicted, removed=%d remaining=%d", removed, reassembler.ActiveFlows())
	}
}

func TestParseProcNetTCPAndPortsFlag(t *testing.T) {
	sample := `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1001
   1: 0100007F:0BB8 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 1002
   2: 00000000:1538 00000000:0000 0A 00000000:00000000 00:00000000 00000000   999        0 1003
   3: 00000000:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 1004
   4: 00000000:18EB 00000000:0000 0A 00000000:00000000 00:00000000 00000000   999        0 1005
   5: 00000000:7924 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 1006
   6: 00000000:46A0 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 1007
   7: 0100007F:0FA0 0100007F:C350 01 00000000:00000000 00:00000000 00000000  1000        0 1008
`
	// 0016=22(skip), 0BB8=3000(keep), 1538=5432(skip), 1F90=8080(keep), 18EB=6379(skip), 7924=31012(keep), 46A0=18080(skip), 0FA0=4000(state 01, skip)
	got := ParseProcNetTCP(sample)
	want := []uint16{3000, 8080, 31012}
	if len(got) != len(want) {
		t.Fatalf("ParseProcNetTCP = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("ParseProcNetTCP[%d] = %d, want %d (all=%v)", i, got[i], want[i], got)
		}
	}

	auto, ports, err := ParsePortsFlag("auto")
	if err != nil || !auto || len(ports) != 0 {
		t.Fatalf("ParsePortsFlag(auto) = (%v, %v, %v)", auto, ports, err)
	}
	auto, ports, err = ParsePortsFlag("3000, 8080, 31012, 8080")
	if err != nil || auto || len(ports) != 3 {
		t.Fatalf("ParsePortsFlag(list) = (%v, %v, %v)", auto, ports, err)
	}
}

func TestHTTPStreamPairIntegrity(t *testing.T) {
	const request = "GET /favicon.ico HTTP/1.1\r\nHost: example.test\r\n\r\n"
	const response = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}"
	const info = "HTTP/1.1 100 Continue\r\n\r\n"
	for _, tc := range []struct {
		name    string
		packets []string
		want    int
	}{
		{"orphan response", []string{response, request}, 0},
		{"informational", []string{request, info + response}, 1},
		{"request gap", []string{request, "gap", request, response}, 0},
		{"response gap", []string{request, response, request, "server gap", response}, 1},
		{"pipeline", []string{request + request, response + response}, 2},
		{"tuple reuse", []string{request, "syn", response}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sink := newMemorySink()
			stream := NewHTTPStreamReassembler(StreamConfig{Ports: []uint16{8080}}, sink)
			client, server := uint32(1000), uint32(5000)
			for _, p := range tc.packets {
				switch p {
				case "gap":
					client += 100
				case "server gap":
					server += 80
				case "syn":
					stream.ProcessPacket(buildEthIPv4TCPFrame("192.0.2.10", "192.0.2.11", 55111, 8080, 9000, 2, nil, 0))
				case request, request + request:
					stream.ProcessPacket(buildEthIPv4TCPFrame("192.0.2.10", "192.0.2.11", 55111, 8080, client, 0x18, []byte(p), 0))
					client += uint32(len(p))
				default:
					stream.ProcessPacket(buildEthIPv4TCPFrame("192.0.2.11", "192.0.2.10", 8080, 55111, server, 0x18, []byte(p), 0))
					server += uint32(len(p))
				}
			}
			if len(sink.events) != tc.want {
				t.Fatalf("got %d want %d", len(sink.events), tc.want)
			}
			for _, ev := range sink.events {
				if ev.StatusCode != 200 {
					t.Fatal(ev.StatusCode)
				}
			}
		})
	}
}

func TestEmptyPortSetStopsHTTP(t *testing.T) {
	r := NewHTTPStreamReassembler(StreamConfig{Ports: []uint16{3188}}, nil)
	syn := buildEthIPv4TCPFrame("127.0.0.1", "127.0.0.1", 54321, 3188, 1000, 0x02, nil, 0)
	r.ProcessPacket(syn)
	if r.ActiveFlows() != 1 {
		t.Fatal("initial port not monitored")
	}
	r.SetPorts(nil)
	r.ProcessPacket(syn)
	if r.ActiveFlows() != 0 {
		t.Fatal("empty allowlist retained or accepted a flow")
	}
	r.SetPorts([]uint16{3188})
	r.ProcessPacket(syn)
	if r.ActiveFlows() != 1 {
		t.Fatal("failed to resume")
	}
}

func TestHTTPStreamEphemeralRawIndependentOfPassiveHTTPHost(t *testing.T) {
	sink := newMemorySink()
	reassembler := NewHTTPStreamReassembler(StreamConfig{
		Ports:               []uint16{31000},
		IncludeEphemeralRaw: true,
		RiskBusinessFields:  true,
		RiskHTTPPackets:     true,
		PassiveHTTPHost:     "scoped.example",
		PassiveHTTPPaths:    []string{"/shop"},
	}, sink)
	reqBody := `{"username":"alice","password":"PlaintextPass!123"}`
	req := fmt.Sprintf("POST /api/login HTTP/1.1\r\nHost: other.example\r\nAuthorization: Bearer secret-tok\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", len(reqBody), reqBody)
	resBody := `{"mobile":"13800138000"}`
	res := fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", len(resBody), resBody)
	reassembler.ProcessPacket(buildEthIPv4TCPFrame("127.0.0.1", "127.0.0.1", 55000, 31000, 1000, 0x18, []byte(req), 0))
	reassembler.ProcessPacket(buildEthIPv4TCPFrame("127.0.0.1", "127.0.0.1", 31000, 55000, 5000, 0x18, []byte(res), 0))
	if len(sink.events) != 1 {
		t.Fatalf("expected 1 event, got %d", len(sink.events))
	}
	ev := sink.events[0]
	if ev.HasPacket {
		t.Fatalf("expected HasPacket=false outside PassiveHTTPHost scope")
	}
	if ev.EphemeralRaw == nil || !strings.Contains(ev.EphemeralRaw.RequestBody, "PlaintextPass!123") || !strings.Contains(ev.EphemeralRaw.ResponseBody, "13800138000") {
		t.Fatalf("expected full unredacted EphemeralRaw on all hosts, got %+v", ev.EphemeralRaw)
	}
	if ev.EphemeralRaw.RequestHeaders["Authorization"] != "Bearer secret-tok" {
		t.Fatalf("expected unredacted Authorization header, got %+v", ev.EphemeralRaw.RequestHeaders)
	}
}

func TestRequestPathOnOrdinaryVisit(t *testing.T) {
	sink := newMemorySink()
	r := NewHTTPStreamReassembler(StreamConfig{Ports: []uint16{3218}}, sink)
	req := "GET /api/items HTTP/1.1\r\nHost: www.example.test\r\nX-Request-ID: 1234567890abcdef\r\nTraceparent: 00-1234567890abcdef1234567890abcdef-1234567890abcdef-01\r\n\r\n"
	res := "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
	r.ProcessPacket(buildEthIPv4TCPFrame("192.0.2.11", "192.0.2.12", 55000, 3218, 1000, 0x18, []byte(req), 0))
	r.ProcessPacket(buildEthIPv4TCPFrame("192.0.2.12", "192.0.2.11", 3218, 55000, 5000, 0x18, []byte(res), 0))
	if len(sink.events) != 1 {
		t.Fatalf("got %d events", len(sink.events))
	}
	p := sink.events[0].RequestPath
	if p == nil || p.Target == nil || p.Target.IP != "192.0.2.12" || p.Target.Port != 3218 || p.DurationMS == nil || len(p.RequestKey) != 64 || len(p.TraceKey) != 64 {
		t.Fatalf("unexpected path: %+v", p)
	}
}
