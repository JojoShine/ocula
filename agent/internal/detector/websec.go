package detector

import (
	"encoding/json"
	"net/http"
	"net/url"
	"path"
	"sort"
	"strings"
	"unicode"

	"ocula/agent/internal/protocol"
)

const (
	WeakPasswordMaskedSnippet = "***(弱口令)"
	maxSecuritySignals        = 100
	maxSignalSnippetLen       = 180
)

// commonWeakPasswords contains 150+ Top real-world weak passwords (lowercase).
var commonWeakPasswords = map[string]struct{}{
	"123456": {}, "12345678": {}, "123456789": {}, "1234567890": {}, "12345": {},
	"1234": {}, "1234567": {}, "000000": {}, "111111": {}, "222222": {},
	"333333": {}, "444444": {}, "555555": {}, "666666": {}, "777777": {},
	"888888": {}, "999999": {}, "11111111": {}, "00000000": {}, "66666666": {},
	"88888888": {}, "654321": {}, "987654321": {}, "123123": {}, "123321": {},
	"112233": {}, "121212": {}, "1314520": {}, "5201314": {}, "1029384756": {},
	"0123456789": {}, "123456789a": {}, "123456a": {}, "123456abc": {}, "123456!": {},
	"123456@": {}, "a123456": {}, "a12345678": {}, "a123456789": {}, "aa123456": {},
	"abc123": {}, "abc12345": {}, "abc123456": {}, "abcd1234": {}, "abc@123": {},
	"1q2w3e": {}, "1q2w3e4r": {}, "1q2w3e4r5t": {}, "1qaz2wsx": {}, "1qaz@wsx": {},
	"1qaz!qaz": {}, "qazwsx": {}, "qazwsxedc": {}, "zaq12wsx": {}, "zaq1xsw2": {},
	"qwerty": {}, "qwertyuiop": {}, "qwerty123": {}, "qwerty1": {}, "asdfgh": {},
	"asdfghjkl": {}, "zxcvbn": {}, "zxcvbnm": {}, "qwe123": {}, "qweasd": {},
	"qweasdzxc": {}, "asd123": {}, "asd123456": {}, "zxc123": {}, "zxc123456": {},
	"password": {}, "password1": {}, "password123": {}, "password1234": {}, "password!": {},
	"p@ssw0rd": {}, "p@ssword": {}, "passw0rd": {}, "pass123": {}, "pass1234": {},
	"passwd": {}, "pwd123": {}, "admin": {}, "admin1": {}, "admin123": {},
	"admin1234": {}, "admin12345": {}, "admin123456": {}, "admin@123": {}, "admin!@#": {},
	"admin888": {}, "admin666": {}, "administrator": {}, "root": {}, "root123": {},
	"root1234": {}, "root123456": {}, "root@123": {}, "toor": {}, "guest": {},
	"guest123": {}, "test": {}, "test123": {}, "test1234": {}, "test123456": {},
	"test@123": {}, "user": {}, "user123": {}, "demo": {}, "demo123": {},
	"default": {}, "system": {}, "manager": {}, "superadmin": {}, "support": {},
	"oracle": {}, "postgres": {}, "mysql": {}, "redis": {}, "mongo": {},
	"tomcat": {}, "jenkins": {}, "gitlab": {}, "ubuntu": {}, "centos": {},
	"cisco": {}, "huawei": {}, "huawei123": {}, "alibaba": {}, "tencent": {},
	"welcome": {}, "welcome1": {}, "welcome123": {}, "letmein": {}, "iloveyou": {},
	"monkey": {}, "dragon": {}, "sunshine": {}, "princess": {}, "football": {},
	"baseball": {}, "master": {}, "shadow": {}, "superman": {}, "batman": {},
	"michael": {}, "charlie": {}, "thomas": {}, "robert": {}, "daniel": {},
	"jessica": {}, "ashley": {}, "nicole": {}, "starwars": {}, "freedom": {},
	"whatever": {}, "trustno1": {}, "mustang": {}, "killer": {}, "hockey": {},
	"soccer": {}, "george": {}, "access": {}, "secret": {}, "secret123": {},
	"changeme": {}, "changeit": {}, "temp123": {}, "temp1234": {}, "login": {},
	"login123": {}, "hello": {}, "hello123": {}, "nihao123": {}, "woaini": {},
	"woaini1314": {}, "2024": {}, "2025": {}, "2026": {},
}

var (
	xssTagPatterns = []string{
		"<script",
		"<svg",
	}
	xssPatterns = []string{
		"<script",
		"onerror=",
		"onload=",
		"javascript:",
		"<svg",
		"alert(",
		"document.cookie",
	}
	sqliPatterns = []string{
		"union select",
		"union all select",
		"' or '1'='1",
		"' or 1=1",
		"sleep(",
		"benchmark(",
		"waitfor delay",
		"; drop table",
	}
	sqlErrorPatterns = []string{
		"you have an error in your sql syntax",
		"ora-0",
		"psqlexception",
		"sqlstate[",
		"sqliteexception",
		"oledb",
	}
	pathTraversalPatterns = []string{
		"../",
		`..\`,
		"%2e%2e%2f",
		"%2e%2e/",
		"%2e%2e%5c",
		"/etc/passwd",
		"win.ini",
		"boot.ini",
	}
	cmdOrSSRFPatterns = []string{
		"; cat ",
		"$(whoami)",
		"`id`",
		"${jndi:",
		"169.254.169.254",
		"100.100.100.200",
		"metadata.google.internal",
		"file:///etc/",
	}
	sensitiveDebugPaths = []string{
		"/.env",
		"/.git/config",
		"/actuator/env",
		"/actuator/heapdump",
		"/swagger-ui",
		"/v3/api-docs",
		"/druid/",
		"/phpinfo.php",
	}
	stackTracePatterns = []string{
		"at java.",
		"nullpointerexception",
		"traceback (most recent call last):",
		"whitelabel error page",
		"at object.<anonymous>",
	}
)

// IsWeakPassword returns true if the candidate value matches the built-in Top-100+
// weak password dictionary (case-insensitive).
func IsWeakPassword(value string) bool {
	normalized := strings.ToLower(strings.TrimSpace(value))
	if normalized == "" {
		return false
	}
	_, ok := commonWeakPasswords[normalized]
	return ok
}

func isWeakPasswordFieldKey(key string) bool {
	if key == "" || passStatus(strings.TrimSpace(key)) {
		return false
	}
	lower := strings.ToLower(strings.TrimSpace(key))
	switch lower {
	case "password", "passwd", "pwd", "newpassword", "oldpassword", "new_password", "old_password":
		return true
	}
	return isPasswordKey(key)
}

type signalCollector struct {
	seen    map[string]struct{}
	signals []protocol.SecuritySignal
}

func newSignalCollector() *signalCollector {
	return &signalCollector{
		seen: make(map[string]struct{}),
	}
}

func (c *signalCollector) add(signalType, direction, location, snippet string) {
	if len(c.signals) >= maxSecuritySignals {
		return
	}
	loc := truncateUTF8(location, 256)
	key := signalType + "::" + direction + "::" + loc
	if _, exists := c.seen[key]; exists {
		return
	}
	c.seen[key] = struct{}{}
	c.signals = append(c.signals, protocol.SecuritySignal{
		SignalType:    signalType,
		Direction:     direction,
		Location:      loc,
		SampleSnippet: truncateUTF8(snippet, maxSignalSnippetLen),
	})
}

func collapseSpaces(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	inSpace := false
	for _, r := range s {
		if unicode.IsSpace(r) {
			if !inSpace {
				b.WriteByte(' ')
				inSpace = true
			}
			continue
		}
		inSpace = false
		b.WriteRune(unicode.ToLower(r))
	}
	return b.String()
}

func extractContextSnippet(raw string, pattern string) string {
	if raw == "" {
		return ""
	}
	lowerRaw := strings.ToLower(raw)
	lowerPat := strings.ToLower(pattern)
	idx := strings.Index(lowerRaw, lowerPat)
	if idx < 0 {
		return truncateUTF8(SanitizeText(strings.TrimSpace(raw)), maxSignalSnippetLen)
	}
	start := idx - 24
	if start < 0 {
		start = 0
	}
	end := idx + len(lowerPat) + 48
	if end > len(raw) {
		end = len(raw)
	}
	// Adjust byte offsets to valid UTF-8 boundaries.
	for start > 0 && (raw[start]&0xC0) == 0x80 {
		start--
	}
	for end < len(raw) && (raw[end]&0xC0) == 0x80 {
		end++
	}
	snippet := strings.TrimSpace(raw[start:end])
	return truncateUTF8(SanitizeText(snippet), maxSignalSnippetLen)
}

func matchSQLi(raw string) (string, bool) {
	if raw == "" {
		return "", false
	}
	collapsed := collapseSpaces(raw)
	for _, pat := range sqliPatterns {
		if strings.Contains(collapsed, pat) {
			return pat, true
		}
	}
	return "", false
}

func matchXSS(raw string) ([]string, bool) {
	if raw == "" {
		return nil, false
	}
	lower := strings.ToLower(raw)
	var matched []string
	for _, pat := range xssPatterns {
		if strings.Contains(lower, pat) {
			matched = append(matched, pat)
		}
	}
	return matched, len(matched) > 0
}

func matchPathTraversal(raw string) (string, bool) {
	if raw == "" {
		return "", false
	}
	lower := strings.ToLower(raw)
	for _, pat := range pathTraversalPatterns {
		if strings.Contains(lower, pat) {
			return pat, true
		}
	}
	return "", false
}

func matchCmdOrSSRF(raw string) (string, bool) {
	if raw == "" {
		return "", false
	}
	lower := strings.ToLower(raw)
	for _, pat := range cmdOrSSRFPatterns {
		if strings.Contains(lower, pat) {
			return pat, true
		}
	}
	return "", false
}

func matchSQLError(respBody string) (string, bool) {
	if respBody == "" {
		return "", false
	}
	lower := strings.ToLower(respBody)
	for _, pat := range sqlErrorPatterns {
		idx := strings.Index(lower, pat)
		if idx < 0 {
			continue
		}
		if pat == "ora-0" && idx > 0 && isAlphaNumByte(lower[idx-1]) {
			// Avoid false positives like "fedora-0".
			searchFrom := idx + len(pat)
			found := false
			for searchFrom < len(lower) {
				next := strings.Index(lower[searchFrom:], pat)
				if next < 0 {
					break
				}
				pos := searchFrom + next
				if pos == 0 || !isAlphaNumByte(lower[pos-1]) {
					found = true
					break
				}
				searchFrom = pos + len(pat)
			}
			if !found {
				continue
			}
		}
		return pat, true
	}
	return "", false
}

func matchStackTrace(respBody string) (string, bool) {
	if respBody == "" {
		return "", false
	}
	lower := strings.ToLower(respBody)
	for _, pat := range stackTracePatterns {
		if strings.Contains(lower, pat) {
			return pat, true
		}
	}
	return "", false
}

func swaggerAsset(rawPath string) bool {
	name, _, _ := strings.Cut(rawPath, "?")
	name, _, _ = strings.Cut(name, "#")
	decoded, err := url.PathUnescape(name)
	if err != nil {
		return false
	}
	name = strings.ToLower(decoded)
	if !strings.Contains(name, "/swagger-ui/") || strings.Contains(name, "/.") {
		return false
	}
	switch path.Ext(name) {
	case ".css", ".js", ".mjs", ".cjs", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp", ".avif", ".bmp", ".woff", ".woff2", ".ttf", ".otf", ".eot", ".wasm":
		return true
	}
	return false
}

func matchSensitiveDebugPath(rawPath string) (string, bool) {
	if rawPath == "" {
		return "", false
	}
	lower := strings.ToLower(rawPath)
	for _, dp := range sensitiveDebugPaths {
		switch dp {
		case "/.env":
			if lower == "/.env" || strings.HasPrefix(lower, "/.env.") || strings.HasSuffix(lower, "/.env") {
				return dp, true
			}
		case "/swagger-ui":
			if strings.Contains(lower, dp) && !swaggerAsset(lower) {
				return dp, true
			}
		case "/druid/":
			if lower == "/druid" || strings.Contains(lower, "/druid/") {
				return dp, true
			}
		default:
			if strings.Contains(lower, dp) {
				return dp, true
			}
		}
	}
	return "", false
}

type xssCandidate struct {
	matchedPatterns []string
	hasTagPattern   bool
}

// DetectWebSecuritySignals runs all 10 lightweight edge web-security checks over an HTTP exchange.
// Weak password hits strictly emit "***(弱口令)" and never include raw password plaintext.
func DetectWebSecuritySignals(
	rawPath string,
	rawQuery string,
	authType string,
	reqHeaders http.Header,
	contentType string,
	reqBody string,
	statusCode int,
	respBody string,
) []protocol.SecuritySignal {
	col := newSignalCollector()
	var xssHits []xssCandidate

	inspectAttackValue := func(val, direction, location string) {
		if val == "" {
			return
		}
		if matched, ok := matchXSS(val); ok {
			hasTag := false
			for _, m := range matched {
				for _, tp := range xssTagPatterns {
					if m == tp {
						hasTag = true
						break
					}
				}
			}
			xssHits = append(xssHits, xssCandidate{
				matchedPatterns: matched,
				hasTagPattern:   hasTag,
			})
			col.add(protocol.SignalXSSPayload, direction, location, extractContextSnippet(val, matched[0]))
		}
		if pat, ok := matchSQLi(val); ok {
			col.add(protocol.SignalSQLiPayload, direction, location, extractContextSnippet(val, pat))
		}
		if pat, ok := matchPathTraversal(val); ok {
			col.add(protocol.SignalPathTraversal, direction, location, extractContextSnippet(val, pat))
		}
		if pat, ok := matchCmdOrSSRF(val); ok {
			col.add(protocol.SignalCmdInjectionOrSSRF, direction, location, extractContextSnippet(val, pat))
		}
	}

	// 1. Cleartext Basic Auth
	if authType == protocol.AuthTypeBasic {
		col.add(protocol.SignalCleartextBasicAuth, protocol.DirectionHeader, "$.header.authorization", "Authorization: Basic ***")
	}

	// 2. Sensitive debug path returning HTTP 200
	if statusCode == http.StatusOK {
		if matchedPath, ok := matchSensitiveDebugPath(rawPath); ok {
			col.add(
				protocol.SignalSensitiveDebugPath,
				protocol.DirectionResponseBody,
				SanitizeText(rawPath),
				"HTTP 200 "+matchedPath,
			)
		}
	}

	// 3. Raw path inspection (both raw and URL-unescaped)
	if rawPath != "" {
		inspectAttackValue(rawPath, protocol.DirectionQuery, "$.path")
		if unescaped, err := url.PathUnescape(rawPath); err == nil && unescaped != rawPath {
			inspectAttackValue(unescaped, protocol.DirectionQuery, "$.path")
		}
	}

	// 4. Query parameter inspection (weak password + attack payloads)
	if rawQuery != "" {
		vals, err := url.ParseQuery(rawQuery)
		if len(vals) > 0 {
			names := make([]string, 0, len(vals))
			for k := range vals {
				names = append(names, k)
			}
			sort.Strings(names)
			for _, name := range names {
				loc := "$.query." + name
				for _, val := range vals[name] {
					if isWeakPasswordFieldKey(name) && IsWeakPassword(val) {
						col.add(protocol.SignalWeakPassword, protocol.DirectionQuery, loc, WeakPasswordMaskedSnippet)
						continue
					}
					inspectAttackValue(val, protocol.DirectionQuery, loc)
				}
			}
		}
		if err != nil {
			inspectAttackValue(rawQuery, protocol.DirectionQuery, "$.query")
		}
	}

	// 5. Request headers inspection (excluding Authorization / Cookie)
	if reqHeaders != nil {
		names := make([]string, 0, len(reqHeaders))
		for k := range reqHeaders {
			names = append(names, k)
		}
		sort.Strings(names)
		for _, k := range names {
			lower := strings.ToLower(k)
			if lower == "authorization" || lower == "cookie" {
				continue
			}
			joined := strings.Join(reqHeaders[k], ", ")
			inspectAttackValue(joined, protocol.DirectionHeader, "$.header."+lower)
		}
	}

	// 6. Request body inspection (JSON, Form, or raw text)
	trimmedBody := strings.TrimSpace(reqBody)
	if trimmedBody != "" {
		handledStructured := false

		// 6a. JSON body
		if strings.HasPrefix(trimmedBody, "{") || strings.HasPrefix(trimmedBody, "[") {
			dec := json.NewDecoder(strings.NewReader(trimmedBody))
			dec.UseNumber()
			var parsed any
			if err := dec.Decode(&parsed); err == nil {
				handledStructured = true
				var walk func(node any, path string, fieldKey string)
				walk = func(node any, path string, fieldKey string) {
					switch v := node.(type) {
					case string:
						if isWeakPasswordFieldKey(fieldKey) {
							if IsWeakPassword(v) {
								col.add(protocol.SignalWeakPassword, protocol.DirectionRequestBody, path, WeakPasswordMaskedSnippet)
							}
							return
						}
						inspectAttackValue(v, protocol.DirectionRequestBody, path)
					case json.Number:
						if isWeakPasswordFieldKey(fieldKey) && IsWeakPassword(v.String()) {
							col.add(protocol.SignalWeakPassword, protocol.DirectionRequestBody, path, WeakPasswordMaskedSnippet)
						}
					case []any:
						arrayPath := path + "[*]"
						for _, item := range v {
							walk(item, arrayPath, fieldKey)
						}
					case map[string]any:
						keys := make([]string, 0, len(v))
						for k := range v {
							keys = append(keys, k)
						}
						sort.Strings(keys)
						for _, k := range keys {
							nextPath := "$." + k
							if path != "$" {
								nextPath = path + "." + k
							}
							walk(v[k], nextPath, k)
						}
					}
				}
				walk(parsed, "$", "")
			}
		}

		// 6b. Form-urlencoded body
		if !handledStructured && (strings.Contains(strings.ToLower(contentType), "application/x-www-form-urlencoded") || strings.Contains(trimmedBody, "=")) {
			vals, err := url.ParseQuery(trimmedBody)
			if len(vals) > 0 {
				if err == nil {
					handledStructured = true
				}
				names := make([]string, 0, len(vals))
				for k := range vals {
					names = append(names, k)
				}
				sort.Strings(names)
				for _, name := range names {
					loc := "$.form." + name
					for _, val := range vals[name] {
						if isWeakPasswordFieldKey(name) {
							if IsWeakPassword(val) {
								col.add(protocol.SignalWeakPassword, protocol.DirectionRequestBody, loc, WeakPasswordMaskedSnippet)
							}
							continue
						}
						inspectAttackValue(val, protocol.DirectionRequestBody, loc)
					}
				}
			}
		}

		// 6c. Raw text fallback
		if !handledStructured {
			inspectAttackValue(trimmedBody, protocol.DirectionRequestBody, "$raw")
		}
	}

	// 7. Response body checks: reflected XSS, SQL error leak, stack trace leak
	if respBody != "" {
		// 7a. Reflected XSS (status == 200 and same unescaped dangerous substring echoed in response)
		if statusCode == http.StatusOK && len(xssHits) > 0 {
			lowerResp := strings.ToLower(respBody)
			reflectedPat := ""
			for _, hit := range xssHits {
				if hit.hasTagPattern {
					// When payload contains HTML tag pattern (<script / <svg), require the unescaped tag pattern in response
					// so HTML-escaped output (&lt;script&gt;alert(1)&lt;/script&gt;) does not trigger false positives.
					for _, pat := range hit.matchedPatterns {
						if (pat == "<script" || pat == "<svg") && strings.Contains(lowerResp, pat) {
							reflectedPat = pat
							break
						}
					}
				} else {
					for _, pat := range hit.matchedPatterns {
						if strings.Contains(lowerResp, pat) {
							reflectedPat = pat
							break
						}
					}
				}
				if reflectedPat != "" {
					break
				}
			}
			if reflectedPat != "" {
				col.add(protocol.SignalXSSReflected, protocol.DirectionResponseBody, "$raw", extractContextSnippet(respBody, reflectedPat))
			}
		}

		// 7b. SQL error leak
		if pat, ok := matchSQLError(respBody); ok {
			col.add(protocol.SignalSQLErrorLeak, protocol.DirectionResponseBody, "$raw", extractContextSnippet(respBody, pat))
		}

		// 7c. Stack trace leak
		if pat, ok := matchStackTrace(respBody); ok {
			col.add(protocol.SignalStackTraceLeak, protocol.DirectionResponseBody, "$raw", extractContextSnippet(respBody, pat))
		}
	}

	if len(col.signals) == 0 {
		return nil
	}
	return col.signals
}
