package normalize

import (
	"crypto/sha256"
	"encoding/hex"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

const DefaultSalt = "ocula-path-salt-v1"

var (
	uuidRegex     = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	digitsRegex   = regexp.MustCompile(`^\d+$`)
	longHexRegex  = regexp.MustCompile(`(?i)^[0-9a-f]{16,}$`)
	opaqueIDRegex = regexp.MustCompile(`^[A-Za-z0-9_-]{24,}$`)
)

func hasDigit(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= '0' && s[i] <= '9' {
			return true
		}
	}
	return false
}

func hasLetter(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') {
			return true
		}
	}
	return false
}

// ClassifySegment returns "{uuid}", "{id}", or "" when a path segment is static.
func ClassifySegment(segment string) string {
	if uuidRegex.MatchString(segment) {
		return "{uuid}"
	}
	if digitsRegex.MatchString(segment) {
		return "{id}"
	}
	if longHexRegex.MatchString(segment) && (hasDigit(segment) || len(segment) >= 24) {
		return "{id}"
	}
	if opaqueIDRegex.MatchString(segment) && hasDigit(segment) && hasLetter(segment) {
		return "{id}"
	}
	return ""
}

func extractPathOnly(rawPath string) string {
	pathOnly := strings.TrimSpace(rawPath)
	if pathOnly == "" {
		return "/"
	}

	lower := strings.ToLower(pathOnly)
	if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") {
		if u, err := url.Parse(pathOnly); err == nil && u.Path != "" {
			pathOnly = u.Path
		}
	}

	if idx := strings.IndexByte(pathOnly, '#'); idx != -1 {
		pathOnly = pathOnly[:idx]
	}
	if idx := strings.IndexByte(pathOnly, '?'); idx != -1 {
		pathOnly = pathOnly[:idx]
	}

	if !strings.HasPrefix(pathOnly, "/") {
		pathOnly = "/" + pathOnly
	}
	return pathOnly
}

func splitSegments(pathOnly string) []string {
	parts := strings.Split(pathOnly, "/")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

// NormalizePath collapses numeric IDs, Snowflake IDs, UUIDs, long hex hashes,
// and long opaque IDs into `{id}` or `{uuid}` placeholders.
func NormalizePath(rawPath string) string {
	pathOnly := extractPathOnly(rawPath)
	segments := splitSegments(pathOnly)
	if len(segments) == 0 {
		return "/"
	}

	normalized := make([]string, len(segments))
	for i, seg := range segments {
		if kind := ClassifySegment(seg); kind != "" {
			normalized[i] = kind
		} else {
			normalized[i] = seg
		}
	}
	return "/" + strings.Join(normalized, "/")
}

// ExtractPathIDTokenSample extracts dynamic path parameter values and computes
// a salted SHA-256 digest (`id_<16 hex chars>`) so the console can detect IDOR
// traversal bursts across distinct IDs without receiving raw path parameters.
func ExtractPathIDTokenSample(rawPath string, salt ...string) *string {
	pathOnly := extractPathOnly(rawPath)
	segments := splitSegments(pathOnly)

	var idParts []string
	for i, seg := range segments {
		if kind := ClassifySegment(seg); kind != "" {
			idParts = append(idParts, strconv.Itoa(i)+":"+seg)
		}
	}
	if len(idParts) == 0 {
		return nil
	}

	effectiveSalt := DefaultSalt
	if len(salt) > 0 && salt[0] != "" {
		effectiveSalt = salt[0]
	}

	h := sha256.Sum256([]byte(effectiveSalt + ":" + strings.Join(idParts, "|")))
	token := "id_" + hex.EncodeToString(h[:])[:16]
	return &token
}
