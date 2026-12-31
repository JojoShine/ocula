package capture

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"ocula/agent/internal/detector"
	"ocula/agent/internal/protocol"
)

const (
	DefaultMaxStreamBufBytes = 2 * 1024 * 1024 // 2MB per direction
	DefaultMaxTrackedFlows   = 512
	DefaultFlowIdleTimeout   = 15 * time.Second
	DefaultCleanupInterval   = 15 * time.Second
)

// SniffConfig configures passive AF_PACKET HTTP sniffing.
type SniffConfig struct {
	BindPorts           func(*HTTPStreamReassembler)
	Flows               *FlowMeter
	Iface               string
	Ports               string
	OculaBasePath       string
	MaxInspectBytes     int
	Salt                string
	IncludeEphemeralRaw bool
	Reporting           func() *protocol.ReportingPolicy
	RiskBusinessFields  bool
	RiskHTTPPackets     bool
	RawEvidenceHost     string
	PassiveHTTPHost     string
	PassiveHTTPPaths    []string
	Logger              *log.Logger
	OnReady             func()
}

// StreamConfig configures the cross-platform TCP/HTTP stream reassembler.
type StreamConfig struct {
	Ports               []uint16
	OculaBasePath       string
	MaxBufBytes         int
	MaxFlows            int
	IdleTimeout         time.Duration
	CleanupInterval     time.Duration
	Salt                string
	IncludeEphemeralRaw bool
	Reporting           func() *protocol.ReportingPolicy
	RiskBusinessFields  bool
	RiskHTTPPackets     bool
	RawEvidenceHost     string
	PassiveHTTPHost     string
	PassiveHTTPPaths    []string
	OnEvent             func(protocol.IngestEvent)
}

type tcpEndpoint struct {
	ip   [4]byte
	port uint16
}

func (e tcpEndpoint) less(other tcpEndpoint) bool {
	if cmp := bytes.Compare(e.ip[:], other.ip[:]); cmp != 0 {
		return cmp < 0
	}
	return e.port < other.port
}

func (e tcpEndpoint) ipString() string {
	return fmt.Sprintf("%d.%d.%d.%d", e.ip[0], e.ip[1], e.ip[2], e.ip[3])
}

type flowKey struct {
	a, b tcpEndpoint
}

type dirState struct {
	buf      []byte
	next     uint32
	started  bool
	fin      bool
	overflow bool
}

type parsedHTTPReq struct {
	encodedPath bool
	occurredAt  time.Time
	method      string
	host        string
	authority   string
	rawPath     string
	rawQuery    string
	headers     http.Header
	body        string
	hasBody     bool
	truncated   bool
	sourceIP    string
}

type tcpFlow struct {
	invalid     bool
	key         flowKey
	clientDir   int // -1 unknown, 0 = a->b, 1 = b->a
	dirs        [2]dirState
	pendingReqs []*parsedHTTPReq
	lastSeen    time.Time
}

// HTTPStreamReassembler parses Ethernet/SLL + IPv4 + TCP frames, deduplicates
// loopback frames by TCP sequence, reassembles contiguous HTTP/1.x pairs, and
// emits sanitized protocol.IngestEvent values.
type HTTPStreamReassembler struct {
	cfg      StreamConfig
	sink     EventSink
	mu       sync.Mutex
	ports    map[uint16]struct{}
	flows    map[flowKey]*tcpFlow
	stopOnce sync.Once
	stopCh   chan struct{}
}

func NewHTTPStreamReassembler(cfg StreamConfig, sink EventSink) *HTTPStreamReassembler {
	if cfg.MaxBufBytes <= 0 {
		cfg.MaxBufBytes = DefaultMaxStreamBufBytes
	}
	if cfg.MaxFlows <= 0 {
		cfg.MaxFlows = DefaultMaxTrackedFlows
	}
	if cfg.IdleTimeout <= 0 {
		cfg.IdleTimeout = DefaultFlowIdleTimeout
	}
	if cfg.CleanupInterval <= 0 {
		cfg.CleanupInterval = DefaultCleanupInterval
	}
	r := &HTTPStreamReassembler{
		cfg:    cfg,
		sink:   sink,
		ports:  make(map[uint16]struct{}, len(cfg.Ports)),
		flows:  make(map[flowKey]*tcpFlow),
		stopCh: make(chan struct{}),
	}
	for _, p := range cfg.Ports {
		if p > 0 {
			r.ports[p] = struct{}{}
		}
	}
	return r
}

// SetPorts atomically replaces the monitored TCP port whitelist.
func (r *HTTPStreamReassembler) SetPorts(ports []uint16) {
	r.mu.Lock()
	defer r.mu.Unlock()
	next := make(map[uint16]struct{}, len(ports))
	for _, p := range ports {
		if p > 0 {
			next[p] = struct{}{}
		}
	}
	r.ports = next
	for key := range r.flows {
		if !r.acceptsPort(key.a.port, key.b.port) {
			delete(r.flows, key)
		}
	}
}

func (r *HTTPStreamReassembler) acceptsPort(src, dst uint16) bool {
	_, from := r.ports[src]
	_, to := r.ports[dst]
	return from || to
}

// ActiveFlows returns the current number of tracked TCP connections.
func (r *HTTPStreamReassembler) ActiveFlows() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.flows)
}

// StartCleanup launches a periodic goroutine that evicts idle flows (> IdleTimeout).
func (r *HTTPStreamReassembler) StartCleanup(ctx context.Context) {
	ticker := time.NewTicker(r.cfg.CleanupInterval)
	go func() {
		defer ticker.Stop()
		for {
			select {
			case now := <-ticker.C:
				r.Cleanup(now)
			case <-ctx.Done():
				return
			case <-r.stopCh:
				return
			}
		}
	}()
}

// Stop stops background cleanup.
func (r *HTTPStreamReassembler) Stop() {
	r.stopOnce.Do(func() { close(r.stopCh) })
}

// Cleanup evicts flows idle longer than IdleTimeout.
func (r *HTTPStreamReassembler) Cleanup(now time.Time) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	removed := 0
	for k, f := range r.flows {
		if now.Sub(f.lastSeen) > r.cfg.IdleTimeout {
			delete(r.flows, k)
			removed++
		}
	}
	return removed
}

// ProcessPacket decodes an Ethernet II (with optional 802.1Q VLAN) or Linux Cooked
// SLL frame containing IPv4+TCP and feeds it into the reassembler.
func (r *HTTPStreamReassembler) ProcessPacket(raw []byte) {
	src, dst, seq, flags, payload, ok := parseL2IPv4TCP(raw)
	if !ok {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	// No selected ports means no HTTP capture.
	if !r.acceptsPort(src.port, dst.port) {
		return
	}

	var key flowKey
	var dir int
	if src.less(dst) {
		key = flowKey{a: src, b: dst}
		dir = 0
	} else {
		key = flowKey{a: dst, b: src}
		dir = 1
	}

	now := time.Now().UTC()
	flow, exists := r.flows[key]
	if !exists || (flags&0x12 == 0x02) {
		if flags&0x04 != 0 { // ignore RST for unknown flow
			return
		}
		if !exists && len(r.flows) >= r.cfg.MaxFlows {
			r.evictOldestLocked()
		}
		flow = &tcpFlow{
			key:       key,
			clientDir: -1,
			lastSeen:  now,
		}
		r.flows[key] = flow
	}
	flow.lastSeen = now

	if flags&0x04 != 0 { // RST
		delete(r.flows, key)
		return
	}
	if flags&0x02 != 0 && flags&0x10 == 0 { // SYN without ACK -> client
		flow.clientDir = dir
	}

	ds := &flow.dirs[dir]
	if flow.invalid {
		return
	}
	if flags&0x02 != 0 {
		seq++
		if !ds.started {
			ds.next, ds.started = seq, true
		}
	}
	if len(payload) > 0 {
		if ds.started {
			delta := int32(seq - ds.next)
			if delta > 0 {
				// A gap may hide an entire request/response. Never guess FIFO alignment.
				flow.invalidate()
				return
			}
			if delta < 0 {
				overlap := -int64(delta)
				if overlap >= int64(len(payload)) {
					return
				}
				payload = payload[overlap:]
			}
		} else {
			ds.next, ds.started = seq, true
		}
		ds.next += uint32(len(payload))
		if ds.overflow {
			flow.invalidate()
			return
		}
		if len(ds.buf)+len(payload) > r.cfg.MaxBufBytes {
			remain := r.cfg.MaxBufBytes - len(ds.buf)
			if remain > 0 {
				ds.buf = append(ds.buf, payload[:remain]...)
			}
			ds.overflow = true
		} else {
			ds.buf = append(ds.buf, payload...)
		}
	}

	if flags&0x01 != 0 { // FIN
		ds.fin = true
	}

	r.tryParseFlowLocked(flow, now)

	if flow.dirs[0].fin && flow.dirs[1].fin {
		delete(r.flows, key)
	}
}

func (flow *tcpFlow) invalidate() {
	flow.invalid = true
	flow.pendingReqs = nil
	flow.dirs = [2]dirState{}
}

func (r *HTTPStreamReassembler) evictOldestLocked() {
	var oldestKey flowKey
	var oldestTime time.Time
	first := true
	for k, f := range r.flows {
		if first || f.lastSeen.Before(oldestTime) {
			oldestKey = k
			oldestTime = f.lastSeen
			first = false
		}
	}
	if !first {
		delete(r.flows, oldestKey)
	}
}

func (r *HTTPStreamReassembler) tryParseFlowLocked(flow *tcpFlow, now time.Time) {
	// Detect direction from HTTP payload prefix if SYN was not observed.
	if flow.clientDir == -1 {
		for d := 0; d < 2; d++ {
			if startsWithHTTPMethod(flow.dirs[d].buf) {
				flow.clientDir = d
				break
			}
			if bytes.HasPrefix(flow.dirs[d].buf, []byte("HTTP/1.")) {
				flow.clientDir = 1 - d
				break
			}
		}
	}
	if flow.clientDir == -1 {
		return
	}

	cDir := flow.clientDir
	sDir := 1 - cDir
	clientEP, serverEP := flow.key.a, flow.key.b
	if cDir == 1 {
		clientEP, serverEP = flow.key.b, flow.key.a
	}

	// Parse all complete HTTP requests from client->server stream (or prefix on overflow).
	for len(flow.dirs[cDir].buf) > 0 {
		req, consumed, complete := tryParseHTTPRequest(flow.dirs[cDir].buf, clientEP, serverEP, now, flow.dirs[cDir].overflow)
		if !complete {
			break
		}
		flow.dirs[cDir].buf = flow.dirs[cDir].buf[consumed:]
		if req == nil || len(flow.pendingReqs) >= 32 {
			flow.invalidate()
			return
		}
		flow.pendingReqs = append(flow.pendingReqs, req)
	}

	// Parse all complete HTTP responses from server->client stream (or prefix on overflow) and pair FIFO.
	for len(flow.dirs[sDir].buf) > 0 {
		if len(flow.pendingReqs) == 0 {
			// An interim response can arrive while the client is still sending the body.
			if len(flow.dirs[cDir].buf) == 0 {
				flow.invalidate()
				return
			}
			if !bytes.Contains(flow.dirs[sDir].buf, []byte("\r\n\r\n")) {
				return
			}
			status, _, _, _, n, _, ok := tryParseHTTPResponse(flow.dirs[sDir].buf, "", false, false)
			if ok && status >= 100 && status < 200 && status != 101 {
				flow.dirs[sDir].buf = flow.dirs[sDir].buf[n:]
				continue
			}
			flow.invalidate()
			return
		}
		headReq := flow.pendingReqs[0]
		statusCode, resHeaders, resBody, resBytes, consumed, resTruncated, complete := tryParseHTTPResponse(
			flow.dirs[sDir].buf, headReq.method, flow.dirs[sDir].fin, flow.dirs[sDir].overflow,
		)
		if !complete {
			break
		}
		flow.dirs[sDir].buf = flow.dirs[sDir].buf[consumed:]
		if statusCode == 101 || (headReq.method == "CONNECT" && statusCode/100 == 2) {
			flow.invalidate()
			return
		}
		if statusCode/100 == 1 {
			continue
		}
		flow.pendingReqs = flow.pendingReqs[1:]

		if isOculaInternalPath(headReq.rawPath, r.cfg.OculaBasePath) {
			continue
		}

		// When RawEvidenceHost is empty, report full EphemeralRaw for all domains.
		// Otherwise match both request authority and attributed host.
		includeRaw := r.cfg.IncludeEphemeralRaw && (strings.TrimSpace(r.cfg.RawEvidenceHost) == "" ||
			(matchesRawEvidenceHost(headReq.authority, r.cfg.RawEvidenceHost) &&
				matchesRawEvidenceHost(headReq.host, r.cfg.RawEvidenceHost)))
		elapsed := max(int64(0), now.Sub(headReq.occurredAt).Milliseconds())
		ev := detector.BuildEvent(detector.HTTPExchange{
			AttackTrace:         protocol.AttackTrace{PeerIP: clientEP.ipString(), TargetIP: serverEP.ipString(), TargetPort: serverEP.port, DurationMS: &elapsed},
			OccurredAt:          headReq.occurredAt,
			Host:                headReq.host,
			Method:              headReq.method,
			RawPath:             headReq.rawPath,
			RawQuery:            headReq.rawQuery,
			RequestHeaders:      headReq.headers,
			RequestBody:         headReq.body,
			StatusCode:          statusCode,
			ResponseHeaders:     resHeaders,
			ResponseBody:        resBody,
			ResponseBytes:       resBytes,
			SourceIP:            headReq.sourceIP,
			Salt:                r.cfg.Salt,
			IncludeEphemeralRaw: includeRaw,
			Truncated:           headReq.truncated || resTruncated,
		})
		path := protocol.NewRequestPath(headReq.headers.Get("X-Request-Id"), headReq.headers.Get("Traceparent"))
		path.Target = &protocol.PathTarget{IP: serverEP.ipString(), Port: serverEP.port}
		if elapsed <= 86400000 {
			path.DurationMS = &elapsed
		}
		ev.RequestPath = &path
		passive, packets, revision, managed := reportingScope(r.cfg, headReq, serverEP.port)
		// A forwarded Host alone cannot identify a backend route.
		if r.cfg.Reporting != nil && !headReq.encodedPath && strings.EqualFold(headReq.authority, headReq.host) {
			ev.CapturePort = serverEP.port
			if managed && !packets {
				if policy := r.cfg.Reporting(); policy != nil {
					if route := approvedPacketRoute(policy, headReq, serverEP.port); route != "" {
						packets, revision, ev.PacketRouteID = true, policy.Revision, route
					}
				}
			}
		}
		ev.ReportingRevision = revision
		if passive || packets {
			if packets {
				ev.Packet = riskPacket(headReq, resHeaders, resBody, resBytes, resTruncated, &ev.PasswordCheck)
				ev.HasPacket = ev.Packet != nil
				ev.SampleReady = ev.HasPacket && (ev.Packet.RequestBody != "" || ev.Packet.ResponseBody != "" || ev.Packet.QueryString != "" || !ev.Packet.Truncated)
				// The ordinary receipt must never carry query values or a free-form
				// response preview alongside the separately requested evidence.
				ev.MaskedRequest.MaskedQuery = ""
				ev.MaskedResponseSnippet = ""
			}
			if passive && !headReq.truncated && !resTruncated {
				ev.PassiveHTTP = passivePair(headReq, resHeaders, resBody)
			}
		}
		if !managed && r.cfg.RiskBusinessFields && !headReq.truncated && !resTruncated && (len(ev.Findings) > 0 || len(ev.SecuritySignals) > 0) {
			request := businessFields(headReq.body, headReq.headers.Get("Content-Type"))
			response := businessFields(resBody, resHeaders.Get("Content-Type"))
			headers := businessHeaders(headReq.headers)
			if len(headers)+len(request)+len(response) > 0 {
				ev.Business = &protocol.BusinessSnapshot{RequestHeaders: headers, Request: request, Response: response}
				ev.HasBusiness = true
			}
		}
		if slices.ContainsFunc(ev.Findings, func(f protocol.IngestFinding) bool {
			return f.Direction == protocol.DirectionRequestBody && f.DataType == protocol.DataTypePassword
		}) {
			scope := "non_loopback"
			if clientEP.ip[0] == 127 && serverEP.ip[0] == 127 {
				scope = "loopback"
			}
			ev.PlaintextHTTP = &protocol.PlaintextHTTP{Scope: scope, DestinationPort: serverEP.port}
		}
		if r.cfg.OnEvent != nil {
			r.cfg.OnEvent(ev)
		}
		if r.sink != nil {
			r.sink.Enqueue(ev)
		}
	}
}

var httpMethodPrefixes = [][]byte{
	[]byte("GET "), []byte("POST "), []byte("PUT "),
	[]byte("PATCH "), []byte("DELETE "), []byte("HEAD "), []byte("OPTIONS "),
}

func startsWithHTTPMethod(b []byte) bool {
	for _, p := range httpMethodPrefixes {
		if bytes.HasPrefix(b, p) {
			return true
		}
	}
	return false
}

func isOculaInternalPath(rawPath, basePath string) bool {
	const ingest = "/api/v1/ingest/batch"
	const heartbeat = "/api/v1/agents/heartbeat"
	const evidence = "/api/v1/agents/log-evidence"
	if rawPath == evidence || rawPath == basePath+evidence {
		return true
	}
	const guardSync = "/api/v1/ip-guard/sync"
	return rawPath == guardSync || rawPath == basePath+guardSync ||
		rawPath == ingest || rawPath == heartbeat ||
		rawPath == basePath+ingest || rawPath == basePath+heartbeat
}

func matchesRawEvidenceHost(value, allowed string) bool {
	host := strings.TrimSpace(value)
	if withoutPort, _, err := net.SplitHostPort(host); err == nil {
		host = withoutPort
	}
	return host != "" && strings.EqualFold(strings.TrimSuffix(host, "."), strings.TrimSuffix(strings.TrimSpace(allowed), "."))
}

func tryParseHTTPRequest(buf []byte, clientEP, serverEP tcpEndpoint, now time.Time, overflow bool) (*parsedHTTPReq, int, bool) {
	if !startsWithHTTPMethod(buf) {
		return nil, 0, false
	}
	if !bytes.Contains(buf, []byte("\r\n\r\n")) {
		return nil, 0, false
	}
	reader := bytes.NewReader(buf)
	br := bufio.NewReader(reader)
	req, err := http.ReadRequest(br)
	if err != nil {
		return nil, 0, false
	}
	rawBody, err := io.ReadAll(req.Body)
	_ = req.Body.Close()
	truncated := false
	if err != nil {
		if !overflow {
			return nil, 0, false
		}
		truncated = true
	}
	if req.ContentLength > 0 && int64(len(rawBody)) < req.ContentLength {
		if !overflow {
			return nil, 0, false
		}
		truncated = true
	}
	consumed := len(buf) - reader.Len() - br.Buffered()
	if truncated {
		consumed = len(buf)
	}
	if consumed <= 0 {
		return nil, 0, false
	}

	host := strings.TrimSpace(req.Header.Get("X-Forwarded-Host"))
	if host == "" {
		host = strings.TrimSpace(req.Host)
	}
	if host == "" {
		host = fmt.Sprintf("%s:%d", serverEP.ipString(), serverEP.port)
	}

	sourceIP := clientEP.ipString()
	if xff := strings.TrimSpace(req.Header.Get("X-Forwarded-For")); xff != "" {
		if first := strings.TrimSpace(strings.Split(xff, ",")[0]); first != "" {
			sourceIP = first
		}
	} else if xri := strings.TrimSpace(req.Header.Get("X-Real-IP")); xri != "" {
		sourceIP = xri
	}

	var bodyText string
	if IsInspectableContentType(req.Header.Get("Content-Type")) {
		var gzipTrunc bool
		bodyText, gzipTrunc = decodeBodyIfGzipWithTrunc(rawBody, req.Header.Get("Content-Encoding"))
		truncated = truncated || gzipTrunc
	}

	return &parsedHTTPReq{
		occurredAt:  now,
		method:      req.Method,
		host:        host,
		authority:   req.Host,
		rawPath:     req.URL.Path,
		encodedPath: strings.Contains(req.URL.EscapedPath(), "%"),
		rawQuery:    req.URL.RawQuery,
		headers:     req.Header,
		body:        bodyText,
		hasBody:     len(rawBody) > 0,
		truncated:   truncated,
		sourceIP:    sourceIP,
	}, consumed, true
}

func tryParseHTTPResponse(buf []byte, reqMethod string, eof bool, overflow bool) (int, http.Header, string, int, int, bool, bool) {
	if !bytes.HasPrefix(buf, []byte("HTTP/1.")) {
		return 0, nil, "", 0, 0, false, false
	}
	if !bytes.Contains(buf, []byte("\r\n\r\n")) {
		return 0, nil, "", 0, 0, false, false
	}
	reader := bytes.NewReader(buf)
	br := bufio.NewReader(reader)
	resp, err := http.ReadResponse(br, &http.Request{Method: reqMethod})
	if err != nil {
		return 0, nil, "", 0, 0, false, false
	}
	// Close-delimited response (no Content-Length and not chunked) requires TCP FIN unless buffer overflowed.
	noBody := reqMethod == http.MethodHead || (resp.StatusCode >= 100 && resp.StatusCode < 200) ||
		resp.StatusCode == http.StatusNoContent || resp.StatusCode == http.StatusNotModified
	truncated := false
	if !noBody && resp.ContentLength < 0 && len(resp.TransferEncoding) == 0 && !eof {
		if !overflow {
			_ = resp.Body.Close()
			return 0, nil, "", 0, 0, false, false
		}
		truncated = true
	}
	rawBody, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		if !overflow {
			return 0, nil, "", 0, 0, false, false
		}
		truncated = true
	}
	if !noBody && resp.ContentLength > 0 && int64(len(rawBody)) < resp.ContentLength {
		if !overflow {
			return 0, nil, "", 0, 0, false, false
		}
		truncated = true
	}
	consumed := len(buf) - reader.Len() - br.Buffered()
	if truncated {
		consumed = len(buf)
	}
	if consumed <= 0 {
		return 0, nil, "", 0, 0, false, false
	}

	var bodyText string
	if IsInspectableContentType(resp.Header.Get("Content-Type")) {
		var gzipTrunc bool
		bodyText, gzipTrunc = decodeBodyIfGzipWithTrunc(rawBody, resp.Header.Get("Content-Encoding"))
		truncated = truncated || gzipTrunc
	}
	resBytes := len(rawBody)
	if truncated && resp.ContentLength > int64(resBytes) {
		resBytes = int(resp.ContentLength)
	}
	return resp.StatusCode, resp.Header, bodyText, resBytes, consumed, truncated, true
}

// parseL2IPv4TCP decodes Ethernet II (14B + optional 802.1Q VLAN) or Linux Cooked
// SLL (16B) frames into IPv4+TCP metadata and payload.
func parseL2IPv4TCP(raw []byte) (src, dst tcpEndpoint, seq uint32, flags byte, payload []byte, ok bool) {
	ipOff := -1
	// Try Ethernet II (14B header + optional 802.1Q/802.1ad VLAN tags)
	if len(raw) >= 14+20+20 {
		off := 14
		ethType := binary.BigEndian.Uint16(raw[12:14])
		for (ethType == 0x8100 || ethType == 0x88a8) && len(raw) >= off+4+20+20 {
			ethType = binary.BigEndian.Uint16(raw[off+2 : off+4])
			off += 4
		}
		if ethType == 0x0800 && (raw[off]>>4) == 4 && raw[off+9] == 6 {
			ipOff = off
		}
	}
	// Fallback: Linux Cooked SLL (16B header)
	if ipOff < 0 && len(raw) >= 16+20+20 {
		pktType := binary.BigEndian.Uint16(raw[0:2])
		proto := binary.BigEndian.Uint16(raw[14:16])
		off := 16
		if (proto == 0x8100 || proto == 0x88a8) && len(raw) >= off+4+20+20 {
			proto = binary.BigEndian.Uint16(raw[off+2 : off+4])
			off += 4
		}
		if pktType <= 4 && proto == 0x0800 && (raw[off]>>4) == 4 && raw[off+9] == 6 {
			ipOff = off
		}
	}
	if ipOff < 0 {
		return src, dst, 0, 0, nil, false
	}

	ip := raw[ipOff:]
	ihl := int(ip[0]&0x0f) * 4
	if ihl < 20 || len(ip) < ihl+20 || ip[9] != 6 {
		return src, dst, 0, 0, nil, false
	}
	totalLen := int(binary.BigEndian.Uint16(ip[2:4]))
	if totalLen > 0 {
		if totalLen < ihl+20 || totalLen > len(ip) {
			return src, dst, 0, 0, nil, false
		}
		ip = ip[:totalLen]
	}

	copy(src.ip[:], ip[12:16])
	copy(dst.ip[:], ip[16:20])

	tcp := ip[ihl:]
	if len(tcp) < 20 {
		return src, dst, 0, 0, nil, false
	}
	dataOff := int(tcp[12]>>4) * 4
	if dataOff < 20 || dataOff > len(tcp) {
		return src, dst, 0, 0, nil, false
	}
	src.port = binary.BigEndian.Uint16(tcp[0:2])
	dst.port = binary.BigEndian.Uint16(tcp[2:4])
	seq = binary.BigEndian.Uint32(tcp[4:8])
	flags = tcp[13]
	return src, dst, seq, flags, tcp[dataOff:], true
}

// ParsePortsFlag parses "--ports" ("auto" or comma-separated port list like "3000,8080,31012").
func ParsePortsFlag(spec string) (auto bool, ports []uint16, err error) {
	trimmed := strings.TrimSpace(spec)
	if trimmed == "" || strings.EqualFold(trimmed, "auto") {
		return true, nil, nil
	}
	seen := make(map[uint16]struct{})
	for _, tok := range strings.Split(trimmed, ",") {
		tok = strings.TrimSpace(tok)
		if tok == "" {
			continue
		}
		n, err := strconv.Atoi(tok)
		if err != nil || n < 1 || n > 65535 {
			return false, nil, fmt.Errorf("invalid port %q in --ports", tok)
		}
		p := uint16(n)
		if _, ok := seen[p]; !ok {
			seen[p] = struct{}{}
			ports = append(ports, p)
		}
	}
	if len(ports) == 0 {
		return true, nil, nil
	}
	return false, ports, nil
}

// excludedInfraPorts lists common non-HTTP infrastructure ports skipped by auto-discovery.
var excludedInfraPorts = map[uint16]struct{}{
	22: {}, 25: {}, 53: {}, 111: {}, 123: {}, 443: {},
	1433: {}, 1521: {}, 2379: {}, 2380: {}, 3306: {}, 33060: {},
	5432: {}, 5439: {}, 5672: {}, 6379: {}, 6443: {},
	9092: {}, 11211: {}, 18080: {}, 27017: {},
}

// ParseProcNetTCP parses /proc/net/tcp or /proc/net/tcp6 content and returns
// listening (state 0A) local ports excluding common non-HTTP infrastructure ports.
func ParseProcNetTCP(content string) []uint16 {
	var out []uint16
	seen := make(map[uint16]struct{})
	for i, line := range strings.Split(content, "\n") {
		if i == 0 {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 4 || !strings.EqualFold(fields[3], "0A") {
			continue
		}
		colon := strings.LastIndexByte(fields[1], ':')
		if colon < 0 || colon+1 >= len(fields[1]) {
			continue
		}
		port64, err := strconv.ParseUint(fields[1][colon+1:], 16, 16)
		if err != nil || port64 == 0 {
			continue
		}
		p := uint16(port64)
		if _, skip := excludedInfraPorts[p]; skip {
			continue
		}
		if _, dup := seen[p]; !dup {
			seen[p] = struct{}{}
			out = append(out, p)
		}
	}
	return out
}
