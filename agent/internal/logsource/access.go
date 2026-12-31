package logsource

import (
	"encoding/json"
	"errors"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"ocula/agent/internal/normalize"
	"ocula/agent/internal/protocol"
)

const unknownLogHost = "unknown.invalid"

var (
	combinedUA     = regexp.MustCompile(`^\s+"[^"]*"\s+"([^"]*)"`)
	combinedAccess = regexp.MustCompile(`^.*?\[([^\]]+)\]\s+"([^"]+)"\s+([1-5][0-9]{2})(?:\s+([0-9]+|-)|$)`)
	logVariable    = regexp.MustCompile(`\$\{([a-zA-Z_][a-zA-Z0-9_]*)\}|\$([a-zA-Z_][a-zA-Z0-9_]*)`)
	domainLabel    = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
	sensitivePart  = regexp.MustCompile(`(?i)[@=]|^[0-9]{17}[0-9x]$|^[a-z0-9_-]+\.[a-z0-9_-]+\.[a-z0-9_-]+$`)
)

type accessParser struct {
	source  protocol.LogCollection
	pattern *regexp.Regexp
	fields  []string
}

func newAccessParser(source protocol.LogCollection) (accessParser, error) {
	p := accessParser{source: source}
	if source.Host != "" {
		p.source.Host = accessHost(source.Host)
		if p.source.Host == "" || p.source.Host == unknownLogHost {
			return p, errors.New("expected a valid dedicated log domain or IP")
		}
	}
	if source.NginxFormat == "" {
		return p, nil
	}
	if len(source.NginxFormat) > 2048 {
		return p, errors.New("Nginx log format is too long")
	}
	var pattern strings.Builder
	pattern.WriteByte('^')
	start := 0
	for _, match := range logVariable.FindAllStringSubmatchIndex(source.NginxFormat, -1) {
		pattern.WriteString(regexp.QuoteMeta(source.NginxFormat[start:match[0]]))
		pattern.WriteString("(.*?)")
		start = match[1]
		if match[2] >= 0 {
			p.fields = append(p.fields, source.NginxFormat[match[2]:match[3]])
		} else {
			p.fields = append(p.fields, source.NginxFormat[match[4]:match[5]])
		}
	}
	pattern.WriteString(regexp.QuoteMeta(source.NginxFormat[start:]))
	pattern.WriteByte('$')
	if len(p.fields) == 0 || len(p.fields) > 40 {
		return p, errors.New("expected 1 to 40 Nginx log variables")
	}
	p.pattern = regexp.MustCompile(pattern.String())
	return p, nil
}

func (p accessParser) parse(line string) (protocol.IngestEvent, string) {
	var trace *protocol.RequestPath
	var timeText, method, target, request, host, status, size, format, ua, remote string
	switch {
	case strings.HasPrefix(line, "{"):
		var fields map[string]json.RawMessage
		if json.Unmarshal([]byte(line), &fields) != nil {
			return protocol.IngestEvent{}, ""
		}
		get := func(key string, defaults ...string) string {
			if mapped := p.source.JSONFields[key]; mapped != "" {
				defaults = []string{mapped}
			}
			for _, name := range defaults {
				if raw := fields[name]; len(raw) > 0 {
					var value string
					if json.Unmarshal(raw, &value) == nil && value != "" {
						return value
					}
					var number json.Number
					if json.Unmarshal(raw, &number) == nil && number != "" {
						return string(number)
					}
				}
			}
			return ""
		}
		timeText = get("timestamp", "time_iso8601", "timestamp", "time", "time_local", "@timestamp", "msec")
		method = get("method", "request_method", "method")
		target = get("path", "uri", "request_uri", "path")
		request = get("request", "request")
		host = get("host", "http_host", "host", "server_name")
		status = get("status", "status", "status_code")
		size = get("bytes", "body_bytes_sent", "bytes_sent", "response_bytes")
		ua = get("userAgent", "http_user_agent", "user_agent")
		_ = json.Unmarshal(fields["remote_addr"], &remote)
		trace = nginxPath(get("requestId", "request_id", "http_x_request_id", "requestId"), get("traceparent", "http_traceparent", "traceparent"),
			get("upstream", "upstream_addr", "upstream"), get("upstreamStatus", "upstream_status"), get("upstreamTime", "upstream_response_time"), get("requestTime", "request_time", "rt"))
		format = "json"
	case p.pattern != nil:
		parts := p.pattern.FindStringSubmatch(line)
		if parts == nil {
			return protocol.IngestEvent{}, ""
		}
		fields := make(map[string]string, len(p.fields))
		for i, name := range p.fields {
			fields[name] = parts[i+1]
		}
		timeText = firstField(fields, "time_iso8601", "time_local", "msec")
		method = fields["request_method"]
		target = firstField(fields, "uri", "request_uri")
		request = fields["request"]
		host = firstField(fields, "http_host", "host", "server_name")
		status = fields["status"]
		size = firstField(fields, "body_bytes_sent", "bytes_sent")
		ua = fields["http_user_agent"]
		remote = fields["remote_addr"]
		trace = nginxPath(firstField(fields, "request_id", "http_x_request_id"), fields["http_traceparent"], fields["upstream_addr"], fields["upstream_status"], fields["upstream_response_time"], fields["request_time"])
		format = "nginx"
	default:
		if parts := combinedAccess.FindStringSubmatch(line); parts != nil {
			timeText, request, status, size = parts[1], parts[2], parts[3], parts[4]
			if match := combinedUA.FindStringSubmatch(line[len(parts[0]):]); match != nil {
				ua = match[1]
			}
			if addr, rest, ok := strings.Cut(line, " - "); ok && strings.HasPrefix(rest, "- [") {
				remote = addr
			}
			format = "combined"
		} else if fields := strings.Fields(line); len(fields) == 6 && strings.HasPrefix(fields[4], "upstream=") && strings.HasPrefix(fields[5], "rt=") {
			timeText, method, target, status = fields[0], fields[1], fields[2], fields[3]
			trace = nginxPath("", "", strings.TrimPrefix(fields[4], "upstream="), "", "", strings.TrimPrefix(fields[5], "rt="))
			format = "haian_dedicated"
		}
	}

	if parts := strings.Fields(request); len(parts) == 3 && strings.HasPrefix(parts[2], "HTTP/") {
		if method == "" {
			method = parts[0]
		}
		if target == "" {
			target = parts[1]
		}
	}
	method = strings.ToUpper(method)
	occurredAt, ok := parseAccessTime(timeText)
	if !ok || !httpMethod.MatchString(method) || !validStatus(status) {
		return protocol.IngestEvent{}, ""
	}

	uri, err := url.ParseRequestURI(target)
	if err != nil || (uri.Scheme != "" && uri.Scheme != "http" && uri.Scheme != "https") {
		return protocol.IngestEvent{}, ""
	}
	path := normalizedAccessPath(uri.Path)
	if path == "" {
		return protocol.IngestEvent{}, ""
	}
	authority := accessHost(host)
	if authority == "" {
		authority = accessHost(uri.Host)
	}
	if authority == "" {
		authority = p.source.Host
	}
	if authority == "" {
		authority = unknownLogHost
	}
	code, _ := strconv.Atoi(status)
	count, _ := strconv.ParseUint(size, 10, 31)

	var quality *protocol.VisitQuality
	peer := net.ParseIP(remote)
	if ua != "" || peer != nil {
		quality = &protocol.VisitQuality{Family: protocol.ClientFamily(ua), Client: protocol.ClientType(ua)}
		if peer != nil {
			quality.PeerIP = peer.String()
		}
	}
	return protocol.IngestEvent{
		RequestPath: trace,
		Quality:     quality,
		OccurredAt:  occurredAt.UTC().Format(time.RFC3339Nano), Host: authority,
		Method: method, RawPath: path, NormalizedPath: path, StatusCode: code, ResponseBytes: int(count),
		AuthType: protocol.AuthTypeNone, Findings: []protocol.IngestFinding{},
		MaskedRequest: protocol.MaskedRequest{QueryKeys: []string{}, HeaderKeys: []string{}},
		RequestKeys:   []string{}, ResponseKeys: []string{},
	}, format
}

func firstField(fields map[string]string, names ...string) string {
	for _, name := range names {
		if fields[name] != "" && fields[name] != "-" {
			return fields[name]
		}
	}
	return ""
}

func parseAccessTime(value string) (time.Time, bool) {
	for _, layout := range []string{time.RFC3339Nano, "02/Jan/2006:15:04:05 -0700"} {
		if timestamp, err := time.Parse(layout, value); err == nil {
			return timestamp, true
		}
	}
	if len(value) >= 10 && len(value) <= 20 {
		seconds, ms, _ := strings.Cut(value, ".")
		if ts, err := strconv.ParseInt(seconds, 10, 64); err == nil && ts > 0 && ts < 253402300800 {
			nanos, err := strconv.Atoi((ms + "000000000")[:9])
			if err == nil {
				return time.Unix(ts, int64(nanos)), true
			}
		}
	}
	return time.Time{}, false
}

func accessHost(raw string) string {
	raw = strings.ToLower(strings.TrimSpace(raw))
	host, port := raw, ""
	if parsedHost, parsedPort, err := net.SplitHostPort(raw); err == nil {
		n, err := strconv.ParseUint(parsedPort, 10, 16)
		if err != nil || n == 0 {
			return ""
		}
		host, port = parsedHost, ":"+strconv.FormatUint(n, 10)
	}
	host = strings.TrimSuffix(strings.Trim(strings.TrimSuffix(host, "."), "[]"), ".")
	if ip := net.ParseIP(host); ip != nil {
		if ip.IsLoopback() || ip.IsUnspecified() {
			return ""
		}
		if ip.To4() == nil {
			return "[" + ip.String() + "]" + port
		}
		return ip.String() + port
	}
	labels := strings.Split(host, ".")
	if len(labels) < 2 || len(host)+len(port) > 253 || host == "unknown.invalid" || strings.HasSuffix(host, ".localhost") {
		return ""
	}
	last := labels[len(labels)-1]
	if _, err := strconv.Atoi(last); err == nil {
		return ""
	}
	for _, label := range labels {
		if !domainLabel.MatchString(label) {
			return ""
		}
	}
	return host + port
}

func normalizedAccessPath(path string) string {
	if !utf8.ValidString(path) || strings.IndexFunc(path, unicode.IsControl) >= 0 {
		return ""
	}
	base := normalize.NormalizePath(path)
	segments := strings.Split(base, "/")
	for i, segment := range segments {
		if sensitivePart.MatchString(segment) || (len(segment) >= 20 && strings.IndexFunc(segment, unicode.IsDigit) >= 0 && strings.IndexFunc(segment, unicode.IsLetter) >= 0) {
			segments[i] = "{redacted}"
		}
	}
	result := strings.Join(segments, "/")
	if len(result) > 1024 {
		return "/{long-path}"
	}
	return result
}
