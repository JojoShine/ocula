package capture

import (
	"bytes"
	"encoding/json"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"unicode/utf8"

	"ocula/agent/internal/detector"
	"ocula/agent/internal/protocol"
)

const filtered = "[filtered]"

var fieldName = regexp.MustCompile(`^[a-zA-Z_\p{Han}][a-zA-Z0-9_\p{Han}.\[\]-]{0,79}$`)
var credentialName = regexp.MustCompile(`(?i)(pass(word|wd|code|phrase)?|pwd|token|session|cookie|auth|credential|secret|signature|ticket|key|csrf|xsrf|nonce|captcha|otp|pin|verify|verification|checkcode|code|sid|jwt|accessid|clientid|openid|unionid|authorization|proof|passcode|assert|securityanswer|assertion|saml|login|cvv|cvc|salt|cert|sign|refresh|密[码钥]|口令|令牌|验证码)`)
var credentialText = regexp.MustCompile(`(?i)(bearer\s|basic\s|digest\s|-----BEGIN|eyJ[A-Za-z0-9_-]*\.|[a-z0-9_+/=-]{32,}|(pwd|pass\w*|token|auth\w*|secret|cookie|session|key)["'\s]*[:=]|[a-z]+://[^/\s]+@)`)

var fieldSeparators = strings.NewReplacer("_", "", "-", "", ".", "")

func protectedField(name string) bool {
	return credentialName.MatchString(fieldSeparators.Replace(name))
}

// Preserve ordinary JSON verbatim, including number precision. Never forward
// opaque payloads, free-form text or partial/unparseable structured bodies.
var passwordField = regexp.MustCompile(`(?i)^(?:(?:user|new|old|login|confirm)?pass(?:word|wd)?|pwd|密码|口令)$`)

// Only a coarse result leaves the parser. A non-match does not certify strength.
func assessPassword(result *string, name string, value any) {
	if result == nil || *result == "common" || !passwordField.MatchString(fieldSeparators.Replace(name)) {
		return
	}
	var text string
	switch v := value.(type) {
	case string:
		text = v
	case json.Number:
		text = v.String()
	}
	switch {
	case text == "" || unsafeValue(text) || text == filtered || strings.Trim(text, "*•") == "":
		if *result == "" {
			*result = "unknown"
		}
	case detector.IsWeakPassword(text):
		*result = "common"
	case utf8.RuneCountInString(text) < 8:
		*result = "short"
	case *result == "":
		*result = "unflagged"
	}
}

func packetFields(raw string, form bool) (string, bool) {
	return checkedFields(raw, form, nil)
}

func checkedFields(raw string, form bool, assessment *string) (string, bool) {
	if raw == "" {
		return "", true
	}
	if len(raw) > 64<<10 || !utf8.ValidString(raw) {
		return "", false
	}
	if form {
		values, err := url.ParseQuery(raw)
		if err != nil || len(values) > 256 {
			return "", false
		}
		changed := false
		for k, vs := range values {
			if !fieldName.MatchString(k) {
				return "", false
			}
			for i, v := range vs {
				assessPassword(assessment, k, v)
				if protectedField(k) || unsafeValue(v) {
					vs[i] = filtered
					changed = true
				}
			}
		}
		if changed {
			return values.Encode(), true
		}
		return raw, true
	}
	if !json.Valid([]byte(raw)) {
		return "", false
	}
	var root any
	decoder := json.NewDecoder(bytes.NewBufferString(raw))
	decoder.UseNumber()
	if decoder.Decode(&root) != nil {
		return "", false
	}
	switch root.(type) {
	case map[string]any, []any:
	default:
		return "", false
	}
	changed := false
	budget := 4096
	keys := 0
	var clean func(any, int) bool
	clean = func(value any, depth int) bool {
		budget--
		if depth > 16 || budget < 0 {
			return false
		}
		switch x := value.(type) {
		case map[string]any:
			for k, v := range x {
				keys++
				if !fieldName.MatchString(k) || k == "__proto__" || k == "constructor" || k == "prototype" {
					return false
				}
				assessPassword(assessment, k, v)
				if protectedField(k) || unsafeValue(v) {
					x[k] = filtered
					changed = true
					continue
				}
				if !clean(v, depth+1) {
					return false
				}
			}
		case []any:
			for i, v := range x {
				if unsafeValue(v) {
					x[i] = filtered
					changed = true
					continue
				}
				if !clean(v, depth+1) {
					return false
				}
			}
		}
		return true
	}
	if !clean(root, 0) {
		return "", false
	}
	if !changed && strings.Count(raw, ":") == keys {
		return raw, true
	}
	b, err := json.Marshal(root)
	return string(b), err == nil
}

func unsafeValue(value any) bool {
	s, ok := value.(string)
	if !ok {
		return false
	}
	return len(s) > 4096 || credentialText.MatchString(s) || strings.ContainsAny(s, "{}") || strings.Contains(s, "%")
}

func packetBody(raw string, headers http.Header, assessment *string) (string, bool) {
	if raw == "" {
		return "", true
	}
	media, _, err := mime.ParseMediaType(headers.Get("Content-Type"))
	if err != nil {
		return "", false
	}
	if media == "application/x-www-form-urlencoded" {
		return checkedFields(raw, true, assessment)
	}
	if media == "application/json" || strings.HasSuffix(media, "+json") {
		return checkedFields(raw, false, assessment)
	}
	return "", false
}

func riskPacket(req *parsedHTTPReq, headers http.Header, body string, size int, truncated bool, check *string) *protocol.RiskPacket {
	p := &protocol.RiskPacket{RequestHeaders: businessHeaders(req.headers), ResponseHeaders: businessHeaders(headers), Truncated: truncated || req.truncated}
	q, qok := checkedFields(req.rawQuery, true, check)
	if len(q) <= 8192 {
		p.QueryString = q
	} else {
		qok = false
	}
	var aok, bok bool
	if !req.truncated {
		p.RequestBody, aok = packetBody(req.body, req.headers, check)
	}
	if !truncated {
		p.ResponseBody, bok = packetBody(body, headers, nil)
	}
	p.Truncated = p.Truncated || !qok || !aok || !bok || (req.hasBody && req.body == "") || (size > 0 && body == "")
	// Bound the second delivery even when several rules share a single pair.
	buf, err := json.Marshal(p)
	if err != nil {
		return nil
	}
	if len(buf) > 80<<10 {
		p.ResponseBody = ""
		p.Truncated = true
		buf, err = json.Marshal(p)
	}
	if err != nil || len(buf) > 80<<10 {
		return nil
	}
	return p
}
