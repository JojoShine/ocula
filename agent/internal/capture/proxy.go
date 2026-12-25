package capture

import (
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"time"

	"ocula/agent/internal/detector"
	"ocula/agent/internal/protocol"
)

const MaxInspectBytes = 2 * 1024 * 1024 // 2 MB

// EventSink is implemented by reporter.Reporter and test fakes.
type EventSink interface {
	Enqueue(ev protocol.IngestEvent) bool
}

type ProxyConfig struct {
	TargetURL           string
	MaxInspectBytes     int
	Salt                string
	IncludeEphemeralRaw bool
	Transport           http.RoundTripper
}

type reqMetaContextKey struct{}

type capturedReqMeta struct {
	occurredAt time.Time
	host       string
	method     string
	rawPath    string
	rawQuery   string
	headers    http.Header
	body       []byte
	truncated  bool
	peerIP     string
	sourceIP   string
}

// IsInspectableContentType returns true for text/JSON/form/XML payloads and
// false for binary, media, archives, PDFs, and SSE streams.
func IsInspectableContentType(ct string) bool {
	ct = strings.ToLower(strings.TrimSpace(ct))
	if idx := strings.IndexByte(ct, ';'); idx != -1 {
		ct = strings.TrimSpace(ct[:idx])
	}
	if ct == "" {
		return true
	}
	if ct == "text/event-stream" {
		return false
	}
	for _, prefix := range []string{"image/", "video/", "audio/", "font/", "multipart/"} {
		if strings.HasPrefix(ct, prefix) {
			return false
		}
	}
	switch ct {
	case "application/octet-stream",
		"application/pdf",
		"application/zip",
		"application/gzip",
		"application/x-gzip",
		"application/x-tar",
		"application/wasm",
		"application/grpc":
		return false
	}
	if strings.HasPrefix(ct, "text/") ||
		ct == "application/json" ||
		strings.HasSuffix(ct, "+json") ||
		ct == "application/x-www-form-urlencoded" ||
		ct == "application/xml" ||
		strings.HasSuffix(ct, "+xml") ||
		ct == "application/javascript" {
		return true
	}
	return false
}

func extractClientIP(r *http.Request) string {
	if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
		parts := strings.Split(xff, ",")
		if len(parts) > 0 && strings.TrimSpace(parts[0]) != "" {
			return strings.TrimSpace(parts[0])
		}
	}
	if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
		return xri
	}
	host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err == nil && host != "" {
		return host
	}
	return strings.TrimSpace(r.RemoteAddr)
}

func decodeBodyIfGzip(raw []byte, contentEncoding string) string {
	text, _ := decodeBodyIfGzipWithTrunc(raw, contentEncoding)
	return text
}

func decodeBodyIfGzipWithTrunc(raw []byte, contentEncoding string) (string, bool) {
	if len(raw) == 0 {
		return "", false
	}
	if strings.Contains(strings.ToLower(contentEncoding), "gzip") {
		gr, err := gzip.NewReader(bytes.NewReader(raw))
		if err == nil {
			defer gr.Close()
			decoded, readErr := io.ReadAll(io.LimitReader(gr, MaxInspectBytes+1))
			if len(decoded) > MaxInspectBytes {
				return string(decoded[:MaxInspectBytes]), true
			}
			if readErr == nil {
				return string(decoded), false
			}
			if len(decoded) > 0 && readErr == io.ErrUnexpectedEOF {
				return string(decoded), true
			}
			return "", false
		}
	}
	return string(raw), false
}

type multiReadCloser struct {
	io.Reader
	io.Closer
}

type teeCaptureCloser struct {
	orig       io.ReadCloser
	inspect    bool
	maxBytes   int
	buf        bytes.Buffer
	overflowed bool
	totalBytes int
	once       sync.Once
	onClose    func(captured []byte, totalBytes int, truncated bool)
}

func (t *teeCaptureCloser) Read(p []byte) (int, error) {
	n, err := t.orig.Read(p)
	if n > 0 {
		t.totalBytes += n
		if t.inspect && !t.overflowed {
			if t.buf.Len()+n <= t.maxBytes {
				_, _ = t.buf.Write(p[:n])
			} else {
				remain := t.maxBytes - t.buf.Len()
				if remain > 0 {
					_, _ = t.buf.Write(p[:remain])
				}
				t.overflowed = true
			}
		}
	}
	if err == io.EOF {
		t.finish()
	}
	return n, err
}

func (t *teeCaptureCloser) Close() error {
	err := t.orig.Close()
	t.finish()
	return err
}

func (t *teeCaptureCloser) finish() {
	t.once.Do(func() {
		if t.onClose == nil {
			return
		}
		var data []byte
		if t.inspect && t.buf.Len() > 0 {
			data = append([]byte(nil), t.buf.Bytes()...)
		}
		t.onClose(data, t.totalBytes, t.overflowed)
	})
}

// NewProxyHandler creates a transparent reverse proxy that forwards all traffic
// to TargetURL without ever blocking on detection or console reporting.
func NewProxyHandler(cfg ProxyConfig, sink EventSink) (http.Handler, error) {
	target, err := url.Parse(cfg.TargetURL)
	if err != nil {
		return nil, err
	}
	maxBytes := cfg.MaxInspectBytes
	if maxBytes <= 0 {
		maxBytes = MaxInspectBytes
	}

	proxy := httputil.NewSingleHostReverseProxy(target)
	if cfg.Transport != nil {
		proxy.Transport = cfg.Transport
	}

	origDirector := proxy.Director
	proxy.Director = func(req *http.Request) {
		origDirector(req)
	}

	proxy.ModifyResponse = func(resp *http.Response) error {
		if sink == nil || resp == nil || resp.Request == nil {
			return nil
		}
		meta, _ := resp.Request.Context().Value(reqMetaContextKey{}).(*capturedReqMeta)
		if meta == nil {
			return nil
		}

		resHeaders := resp.Header.Clone()
		statusCode := resp.StatusCode
		inspectResp := IsInspectableContentType(resp.Header.Get("Content-Type"))

		dispatch := func(respBody []byte, totalBytes int, respTruncated bool) {
			go func() {
				reqText, reqGzipTrunc := decodeBodyIfGzipWithTrunc(meta.body, meta.headers.Get("Content-Encoding"))
				resText, resGzipTrunc := decodeBodyIfGzipWithTrunc(respBody, resHeaders.Get("Content-Encoding"))

				elapsed := time.Since(meta.occurredAt).Milliseconds()
				ev := detector.BuildEvent(detector.HTTPExchange{
					AttackTrace:         protocol.AttackTrace{PeerIP: meta.peerIP, DurationMS: &elapsed},
					OccurredAt:          meta.occurredAt,
					Host:                meta.host,
					Method:              meta.method,
					RawPath:             meta.rawPath,
					RawQuery:            meta.rawQuery,
					RequestHeaders:      meta.headers,
					RequestBody:         reqText,
					StatusCode:          statusCode,
					ResponseHeaders:     resHeaders,
					ResponseBody:        resText,
					ResponseBytes:       totalBytes,
					SourceIP:            meta.sourceIP,
					Salt:                cfg.Salt,
					IncludeEphemeralRaw: cfg.IncludeEphemeralRaw,
					Truncated:           meta.truncated || respTruncated || reqGzipTrunc || resGzipTrunc,
				})
				sink.Enqueue(ev)
			}()
		}

		if resp.Body == nil || resp.Body == http.NoBody {
			dispatch(nil, 0, false)
			return nil
		}

		resp.Body = &teeCaptureCloser{
			orig:     resp.Body,
			inspect:  inspectResp,
			maxBytes: maxBytes,
			onClose:  dispatch,
		}
		return nil
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := r.Host
		if host == "" {
			host = target.Host
		}
		peer, _, _ := net.SplitHostPort(r.RemoteAddr)
		meta := &capturedReqMeta{peerIP: peer,
			occurredAt: time.Now().UTC(),
			host:       host,
			method:     r.Method,
			rawPath:    r.URL.Path,
			rawQuery:   r.URL.RawQuery,
			headers:    r.Header.Clone(),
			sourceIP:   extractClientIP(r),
		}

		if r.Body != nil && r.Body != http.NoBody && IsInspectableContentType(r.Header.Get("Content-Type")) {
			origBody := r.Body
			limited, err := io.ReadAll(io.LimitReader(origBody, int64(maxBytes)+1))
			if err == nil {
				if len(limited) <= maxBytes {
					_ = origBody.Close()
					meta.body = limited
					r.Body = io.NopCloser(bytes.NewReader(limited))
				} else {
					// Oversized body: stream completely to upstream, retain first maxBytes prefix for inspection.
					meta.body = append([]byte(nil), limited[:maxBytes]...)
					meta.truncated = true
					r.Body = multiReadCloser{
						Reader: io.MultiReader(bytes.NewReader(limited), origBody),
						Closer: origBody,
					}
				}
			}
		}

		ctx := context.WithValue(r.Context(), reqMetaContextKey{}, meta)
		proxy.ServeHTTP(w, r.WithContext(ctx))
	}), nil
}
