package capture

import (
	"encoding/json"
	"net/http"
	"ocula/agent/internal/protocol"
	"path"
	"strings"
	"time"
)

// A managed policy replaces the old file switches, including when disabled or expired.
func reportingScope(cfg StreamConfig, req *parsedHTTPReq, port uint16) (bool, bool, string, bool) {
	if cfg.Reporting != nil {
		if p := cfg.Reporting(); p != nil {
			if time.Now().Before(p.Until) && (p.Passive || p.Packets) {
				for _, s := range p.Scopes {
					if s.Port != 0 && s.Port != port {
						continue
					}
					if req.rawPath != s.Path && !strings.HasPrefix(req.rawPath, s.Path+"/") {
						continue
					}
					if passiveScope(StreamConfig{RawEvidenceHost: s.Host, PassiveHTTPPaths: []string{s.Path}}, req) {
						return p.Passive, p.Packets, p.Revision, true
					}
				}
			}
			return false, false, "", true
		}
	}
	ok := cfg.RiskBusinessFields && passiveScope(cfg, req)
	return ok, ok && cfg.RiskHTTPPackets, "", false
}

func passiveScope(cfg StreamConfig, req *parsedHTTPReq) bool {
	host := cfg.PassiveHTTPHost
	if host == "" {
		host = cfg.RawEvidenceHost
	}
	p := req.rawPath
	if host == "" || !matchesRawEvidenceHost(req.authority, host) || !matchesRawEvidenceHost(req.host, host) ||
		path.Clean(p) != strings.TrimSuffix(p, "/") || strings.ContainsAny(p, "\\%;?#\x00") {
		return false
	}
	for _, prefix := range cfg.PassiveHTTPPaths {
		if len(prefix) > 1 && prefix[0] == '/' && (p == prefix || strings.HasPrefix(p, prefix+"/")) {
			return true
		}
	}
	return false
}

// Preserve nested arrays and objects for the approved fields. Never fall back
// to copying unparsed text, opaque values or an unrecognized container.
func passiveBody(text, media string) any {
	if len(text) == 0 || len(text) > 65536 {
		return nil
	}
	if strings.HasPrefix(strings.ToLower(media), "application/x-www-form-urlencoded") {
		return businessFields(text, media)
	}
	var root any
	if json.Unmarshal([]byte(text), &root) != nil {
		return nil
	}
	budget := 512
	var project func(any, int) any
	project = func(v any, depth int) any {
		budget--
		if depth > 8 || budget < 0 {
			return nil
		}
		switch x := v.(type) {
		case []any:
			if len(x) > budget {
				budget = -1
				return nil
			}
			out := make([]any, len(x))
			for i, child := range x {
				out[i] = project(child, depth+1)
			}
			return out
		case map[string]any:
			out := make(map[string]any)
			for k, child := range x {
				if businessContainer.MatchString(k) {
					out[k] = project(child, depth+1)
				} else if allowedBusinessValue(k, child) {
					out[k] = child
				}
			}
			return out
		}
		return nil
	}
	result := project(root, 0)
	if budget < 0 {
		return nil
	}
	return result
}

func passivePair(req *parsedHTTPReq, headers http.Header, response string) *protocol.PassiveHTTP {
	pair := &protocol.PassiveHTTP{
		RequestHeaders: businessHeaders(req.headers), ResponseHeaders: businessHeaders(headers),
		Query:    businessFields(req.rawQuery, "application/x-www-form-urlencoded"),
		Request:  passiveBody(req.body, req.headers.Get("Content-Type")),
		Response: passiveBody(response, headers.Get("Content-Type")),
	}
	data, err := json.Marshal(pair)
	if err != nil || len(data) > 16384 {
		return nil
	}
	return pair
}

// Route approval is limited to the existing packet policy. It never grants passive body inspection.
func approvedPacketRoute(p *protocol.ReportingPolicy, req *parsedHTTPReq, port uint16) string {
	if !p.Packets || !time.Now().Before(p.Until) || port == 0 || req.encodedPath || !strings.EqualFold(req.authority, req.host) {
		return ""
	}
	observed := req.rawPath
	if !strings.HasPrefix(observed, "/") || (observed != "/" && path.Clean(observed) != strings.TrimSuffix(observed, "/")) || strings.ContainsAny(observed, "\\%;?#\x00") {
		return ""
	}
	id := ""
	for _, r := range p.ProxyScopes {
		if r.Port != port || !strings.EqualFold(req.host, r.Host) || r.BackendPrefix == "" || r.PublicPrefix == "" {
			continue
		}
		prefix := strings.TrimSuffix(r.BackendPrefix, "/")
		if observed != prefix && !strings.HasPrefix(observed, prefix+"/") {
			continue
		}
		if id != "" {
			return ""
		}
		mapped := *req
		mapped.rawPath = r.PublicPrefix + strings.TrimPrefix(observed, prefix)
		for _, scope := range p.Scopes {
			if scope.Port == 0 && scope.Host == r.Host && passiveScope(StreamConfig{RawEvidenceHost: scope.Host, PassiveHTTPPaths: []string{scope.Path}}, &mapped) {
				id = r.ID
				break
			}
		}
	}
	return id
}
