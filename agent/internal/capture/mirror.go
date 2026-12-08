package capture

import (
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"ocula/agent/internal/detector"
	"ocula/agent/internal/protocol"
)

type MirrorConfig struct {
	MaxInspectBytes     int
	Salt                string
	IncludeEphemeralRaw bool
}

// HTTPPairPayload represents a request+response pair pushed by OpenResty/APISIX/Envoy
// to POST /collector/http-pair.
type HTTPPairPayload struct {
	OccurredAt      string            `json:"occurredAt"`
	Timestamp       string            `json:"timestamp"`
	Host            string            `json:"host"`
	Method          string            `json:"method"`
	URL             string            `json:"url"`
	Path            string            `json:"path"`
	RawPath         string            `json:"rawPath"`
	Query           string            `json:"query"`
	RequestHeaders  map[string]string `json:"requestHeaders"`
	ReqHeaders      map[string]string `json:"reqHeaders"`
	RequestBody     string            `json:"requestBody"`
	ReqBody         string            `json:"reqBody"`
	StatusCode      int               `json:"statusCode"`
	Status          int               `json:"status"`
	ResponseHeaders map[string]string `json:"responseHeaders"`
	ResHeaders      map[string]string `json:"resHeaders"`
	ResponseBody    string            `json:"responseBody"`
	ResBody         string            `json:"resBody"`
	ResponseBytes   int               `json:"responseBytes"`
	SourceIP        string            `json:"sourceIp"`
	ClientIP        string            `json:"clientIp"`
}

// NewMirrorHandler creates an HTTP handler supporting:
//  1. POST /collector/http-pair for gateway (OpenResty/APISIX/Envoy) request+response pairs;
//  2. Any other path as an Nginx `mirror` async sink returning 204 No Content immediately.
func NewMirrorHandler(cfg MirrorConfig, sink EventSink) http.Handler {
	maxBytes := cfg.MaxInspectBytes
	if maxBytes <= 0 {
		maxBytes = MaxInspectBytes
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/collector/http-pair" {
			handleHTTPPair(w, r, maxBytes, cfg.Salt, cfg.IncludeEphemeralRaw, sink)
			return
		}
		handleNginxMirror(w, r, maxBytes, cfg.Salt, cfg.IncludeEphemeralRaw, sink)
	})
}

func handleNginxMirror(w http.ResponseWriter, r *http.Request, maxBytes int, salt string, includeEphemeralRaw bool, sink EventSink) {
	var bodyBytes []byte
	var truncated bool
	if r.Body != nil && r.Body != http.NoBody && IsInspectableContentType(r.Header.Get("Content-Type")) {
		data, err := io.ReadAll(io.LimitReader(r.Body, int64(maxBytes)+1))
		if err == nil {
			if len(data) <= maxBytes {
				bodyBytes = data
			} else {
				bodyBytes = data[:maxBytes]
				truncated = true
			}
		}
		_ = r.Body.Close()
	}

	host := strings.TrimSpace(r.Header.Get("X-Forwarded-Host"))
	if host == "" {
		host = r.Host
	}
	method := strings.TrimSpace(r.Header.Get("X-Original-Method"))
	if method == "" {
		method = r.Method
	}
	rawPath := r.URL.Path
	rawQuery := r.URL.RawQuery
	if origURI := strings.TrimSpace(r.Header.Get("X-Original-URI")); origURI != "" {
		if u, err := url.Parse(origURI); err == nil {
			if u.Path != "" {
				rawPath = u.Path
			}
			if u.RawQuery != "" {
				rawQuery = u.RawQuery
			}
		}
	}

	headers := r.Header.Clone()
	sourceIP := extractClientIP(r)
	now := time.Now().UTC()

	// Respond 204 immediately so gateway mirror never waits.
	w.WriteHeader(http.StatusNoContent)

	if sink == nil {
		return
	}
	go func() {
		reqText, gzipTrunc := decodeBodyIfGzipWithTrunc(bodyBytes, headers.Get("Content-Encoding"))
		ev := detector.BuildEvent(detector.HTTPExchange{
			OccurredAt:          now,
			Host:                host,
			Method:              method,
			RawPath:             rawPath,
			RawQuery:            rawQuery,
			RequestHeaders:      headers,
			RequestBody:         reqText,
			StatusCode:          200,
			SourceIP:            sourceIP,
			Salt:                salt,
			IncludeEphemeralRaw: includeEphemeralRaw,
			Truncated:           truncated || gzipTrunc,
		})
		sink.Enqueue(ev)
	}()
}

func handleHTTPPair(w http.ResponseWriter, r *http.Request, maxBytes int, salt string, includeEphemeralRaw bool, sink EventSink) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	limit := int64(maxBytes) * 4
	if limit < 1024*1024 {
		limit = 1024 * 1024
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, limit))
	_ = r.Body.Close()
	if err != nil || len(raw) == 0 {
		http.Error(w, `{"error":"empty body"}`, http.StatusBadRequest)
		return
	}

	pairs, err := decodeHTTPPairs(raw)
	if err != nil || len(pairs) == 0 {
		http.Error(w, `{"error":"invalid http-pair json"}`, http.StatusBadRequest)
		return
	}

	accepted := 0
	for _, p := range pairs {
		ev := pairToEventWithLimit(p, r, maxBytes, salt, includeEphemeralRaw)
		if sink != nil {
			sink.Enqueue(ev)
		}
		accepted++
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusAccepted)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"accepted": accepted,
	})
}

func decodeHTTPPairs(raw []byte) ([]HTTPPairPayload, error) {
	trimmed := strings.TrimSpace(string(raw))
	if strings.HasPrefix(trimmed, "[") {
		var list []HTTPPairPayload
		if err := json.Unmarshal([]byte(trimmed), &list); err != nil {
			return nil, err
		}
		return list, nil
	}

	var wrapper struct {
		Pairs []HTTPPairPayload `json:"pairs"`
	}
	if err := json.Unmarshal([]byte(trimmed), &wrapper); err == nil && len(wrapper.Pairs) > 0 {
		return wrapper.Pairs, nil
	}

	var single HTTPPairPayload
	if err := json.Unmarshal([]byte(trimmed), &single); err != nil {
		return nil, err
	}
	return []HTTPPairPayload{single}, nil
}

func pairToEvent(p HTTPPairPayload, r *http.Request, salt string, includeEphemeralRaw bool) protocol.IngestEvent {
	return pairToEventWithLimit(p, r, MaxInspectBytes, salt, includeEphemeralRaw)
}

func pairToEventWithLimit(p HTTPPairPayload, r *http.Request, maxBytes int, salt string, includeEphemeralRaw bool) protocol.IngestEvent {
	occurred := time.Now().UTC()
	ts := firstNonEmpty(p.OccurredAt, p.Timestamp)
	if ts != "" {
		if parsed, err := time.Parse(time.RFC3339Nano, ts); err == nil {
			occurred = parsed.UTC()
		} else if parsed, err := time.Parse(time.RFC3339, ts); err == nil {
			occurred = parsed.UTC()
		}
	}

	host := p.Host
	rawPath := firstNonEmpty(p.RawPath, p.Path)
	rawQuery := p.Query
	if p.URL != "" {
		if u, err := url.Parse(p.URL); err == nil {
			if host == "" && u.Host != "" {
				host = u.Host
			}
			if rawPath == "" && u.Path != "" {
				rawPath = u.Path
			}
			if rawQuery == "" && u.RawQuery != "" {
				rawQuery = u.RawQuery
			}
		}
	}
	if host == "" && r != nil {
		host = r.Host
	}

	reqHeaders := make(http.Header)
	for k, v := range p.ReqHeaders {
		reqHeaders.Set(k, v)
	}
	for k, v := range p.RequestHeaders {
		reqHeaders.Set(k, v)
	}

	resHeaders := make(http.Header)
	for k, v := range p.ResHeaders {
		resHeaders.Set(k, v)
	}
	for k, v := range p.ResponseHeaders {
		resHeaders.Set(k, v)
	}

	statusCode := p.StatusCode
	if statusCode == 0 {
		statusCode = p.Status
	}
	if statusCode == 0 {
		statusCode = 200
	}

	sourceIP := firstNonEmpty(p.SourceIP, p.ClientIP)
	if sourceIP == "" && r != nil {
		sourceIP = extractClientIP(r)
	}

	reqBody := firstNonEmpty(p.RequestBody, p.ReqBody)
	resBody := firstNonEmpty(p.ResponseBody, p.ResBody)
	truncated := false
	if maxBytes > 0 {
		if len(reqBody) > maxBytes {
			reqBody = reqBody[:maxBytes]
			truncated = true
		}
		if len(resBody) > maxBytes {
			resBody = resBody[:maxBytes]
			truncated = true
		}
	}

	return detector.BuildEvent(detector.HTTPExchange{
		OccurredAt:          occurred,
		Host:                host,
		Method:              firstNonEmpty(p.Method, http.MethodGet),
		RawPath:             firstNonEmpty(rawPath, "/"),
		RawQuery:            rawQuery,
		RequestHeaders:      reqHeaders,
		RequestBody:         reqBody,
		StatusCode:          statusCode,
		ResponseHeaders:     resHeaders,
		ResponseBody:        resBody,
		ResponseBytes:       p.ResponseBytes,
		SourceIP:            sourceIP,
		Salt:                salt,
		IncludeEphemeralRaw: includeEphemeralRaw,
		Truncated:           truncated,
	})
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}
