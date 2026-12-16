package capture

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"ocula/agent/internal/detector"
	"ocula/agent/internal/protocol"
)

type harNameValue struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type harEntry struct {
	StartedDateTime string `json:"startedDateTime"`
	ServerIPAddress string `json:"serverIPAddress"`
	Request         *struct {
		Method      string         `json:"method"`
		URL         string         `json:"url"`
		Headers     []harNameValue `json:"headers"`
		QueryString []harNameValue `json:"queryString"`
		PostData    *struct {
			MimeType string `json:"mimeType"`
			Text     string `json:"text"`
		} `json:"postData"`
	} `json:"request"`
	Response *struct {
		Status   int            `json:"status"`
		BodySize int            `json:"bodySize"`
		Headers  []harNameValue `json:"headers"`
		Content  *struct {
			Size     int    `json:"size"`
			MimeType string `json:"mimeType"`
			Text     string `json:"text"`
			Encoding string `json:"encoding"`
		} `json:"content"`
	} `json:"response"`
}

type harDocument struct {
	Log *struct {
		Version string     `json:"version"`
		Entries []harEntry `json:"entries"`
	} `json:"log"`
}

// ParseHARFile reads a HAR 1.2 (or JSON HTTP-pair array) file and returns masked IngestEvents.
func ParseHARFile(path string, salt string, includeEphemeralRaw ...bool) ([]protocol.IngestEvent, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open har file: %w", err)
	}
	defer f.Close()
	return ParseHAR(f, salt, includeEphemeralRaw...)
}

// ParseHAR parses a HAR 1.2 JSON stream (or JSON array of HTTP pairs) into sanitized IngestEvents.
func ParseHAR(r io.Reader, salt string, includeEphemeralRaw ...bool) ([]protocol.IngestEvent, error) {
	includeRaw := len(includeEphemeralRaw) > 0 && includeEphemeralRaw[0]
	raw, err := io.ReadAll(r)
	if err != nil {
		return nil, fmt.Errorf("read har: %w", err)
	}
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" {
		return nil, fmt.Errorf("empty har input")
	}

	// Support JSON array of HTTP pairs as an alternative replay sample format.
	if strings.HasPrefix(trimmed, "[") {
		var pairs []HTTPPairPayload
		if err := json.Unmarshal([]byte(trimmed), &pairs); err != nil {
			return nil, fmt.Errorf("parse json sample array: %w", err)
		}
		events := make([]protocol.IngestEvent, 0, len(pairs))
		for _, p := range pairs {
			events = append(events, pairToEvent(p, nil, salt, includeRaw))
		}
		return events, nil
	}

	var doc harDocument
	if err := json.Unmarshal([]byte(trimmed), &doc); err != nil {
		return nil, fmt.Errorf("parse har json: %w", err)
	}
	if doc.Log == nil || doc.Log.Entries == nil {
		return nil, fmt.Errorf("invalid HAR 1.2 document: missing log.entries")
	}

	events := make([]protocol.IngestEvent, 0, len(doc.Log.Entries))
	for _, entry := range doc.Log.Entries {
		if entry.Request == nil || entry.Request.URL == "" || entry.Request.Method == "" {
			continue
		}
		u, err := url.Parse(entry.Request.URL)
		if err != nil || u.Host == "" {
			continue
		}

		reqHeaders := make(http.Header)
		for _, h := range entry.Request.Headers {
			if h.Name != "" {
				reqHeaders.Add(h.Name, h.Value)
			}
		}
		if entry.Request.PostData != nil && entry.Request.PostData.MimeType != "" && reqHeaders.Get("Content-Type") == "" {
			reqHeaders.Set("Content-Type", entry.Request.PostData.MimeType)
		}

		rawQuery := u.RawQuery
		if len(entry.Request.QueryString) > 0 {
			q := url.Values{}
			for _, qp := range entry.Request.QueryString {
				q.Add(qp.Name, qp.Value)
			}
			rawQuery = q.Encode()
		}

		reqBody := ""
		if entry.Request.PostData != nil {
			reqBody = entry.Request.PostData.Text
		}

		statusCode := 200
		resBytes := 0
		resBody := ""
		resHeaders := make(http.Header)
		if entry.Response != nil {
			if entry.Response.Status >= 100 && entry.Response.Status <= 599 {
				statusCode = entry.Response.Status
			}
			for _, h := range entry.Response.Headers {
				if h.Name != "" {
					resHeaders.Add(h.Name, h.Value)
				}
			}
			if entry.Response.Content != nil {
				rawText := entry.Response.Content.Text
				if rawText != "" && strings.EqualFold(entry.Response.Content.Encoding, "base64") {
					if decoded, err := base64.StdEncoding.DecodeString(rawText); err == nil {
						resBody = string(decoded)
					}
				} else {
					resBody = rawText
				}
				if entry.Response.Content.Size > 0 {
					resBytes = entry.Response.Content.Size
				}
			}
			if resBytes == 0 && entry.Response.BodySize > 0 {
				resBytes = entry.Response.BodySize
			}
		}

		occurred := time.Now().UTC()
		if entry.StartedDateTime != "" {
			if t, err := time.Parse(time.RFC3339Nano, entry.StartedDateTime); err == nil {
				occurred = t.UTC()
			} else if t, err := time.Parse(time.RFC3339, entry.StartedDateTime); err == nil {
				occurred = t.UTC()
			}
		}

		var trace protocol.AttackTrace
		if target := net.ParseIP(entry.ServerIPAddress); target != nil {
			trace.TargetIP = target.String()
		}
		ev := detector.BuildEvent(detector.HTTPExchange{
			OccurredAt:          occurred,
			Host:                u.Host,
			Method:              entry.Request.Method,
			RawPath:             u.Path,
			RawQuery:            rawQuery,
			RequestHeaders:      reqHeaders,
			RequestBody:         reqBody,
			StatusCode:          statusCode,
			ResponseHeaders:     resHeaders,
			ResponseBody:        resBody,
			ResponseBytes:       resBytes,
			AttackTrace:         trace,
			Salt:                salt,
			IncludeEphemeralRaw: includeRaw,
		})
		events = append(events, ev)
	}

	return events, nil
}
