package protocol

import (
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"strings"
)

type PathTarget struct {
	IP         string `json:"ip"`
	Port       uint16 `json:"port"`
	Status     int    `json:"status,omitempty"`
	DurationMS *int64 `json:"durationMs,omitempty"`
}

type RequestPath struct {
	RequestKey string       `json:"requestKey,omitempty"`
	TraceKey   string       `json:"traceKey,omitempty"`
	DurationMS *int64       `json:"durationMs,omitempty"`
	Target     *PathTarget  `json:"target,omitempty"`
	Attempts   []PathTarget `json:"attempts,omitempty"`
	Partial    bool         `json:"partial,omitempty"`
}

var requestIDPattern = regexp.MustCompile(`(?i)^([0-9a-f]{16,64}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$`)
var parentPattern = regexp.MustCompile(`(?i)^00-([0-9a-f]{32})-([0-9a-f]{16})-[0-9a-f]{2}$`)

// Correlation identifiers are hints, not proof of caller identity.
func NewRequestPath(requestID, parent string) RequestPath {
	var p RequestPath
	digest := func(s string) string { b := sha256.Sum256([]byte(s)); return hex.EncodeToString(b[:]) }
	if requestIDPattern.MatchString(requestID) && strings.Trim(requestID, "0-") != "" {
		p.RequestKey = digest(requestID)
	}
	if m := parentPattern.FindStringSubmatch(parent); m != nil && strings.Trim(m[1], "0") != "" && strings.Trim(m[2], "0") != "" {
		p.TraceKey = digest(strings.ToLower(m[1]))
	}
	return p
}
