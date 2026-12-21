package detector

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"ocula/agent/internal/protocol"
)

var (
	ossHost         = regexp.MustCompile(`^(?:[a-z0-9.-]+\.)?oss(?:[.-][a-z0-9-]+)*\.aliyuncs\.com$`)
	ossPostHost     = regexp.MustCompile(`^https://([a-z0-9][a-z0-9-]{1,61}[a-z0-9])\.oss-([a-z0-9-]+)\.aliyuncs\.com/?$`)
	s3Host          = regexp.MustCompile(`^(?:[a-z0-9.-]+\.)?s3(?:[.-][a-z0-9-]+)*\.amazonaws\.com(?:\.cn)?$`)
	cloudSecretName = regexp.MustCompile(`(?i)^(?:aws[-_]?)?(?:access[-_]?key[-_]?secret|secret[-_]?access[-_]?key)$`)
	signedParameter = regexp.MustCompile(`(?i)([?&](?:signature|x-oss-signature|x-amz-signature|security-token|x-oss-security-token|x-amz-security-token|(?:aws[-_]?)?(?:access[-_]?key[-_]?secret|secret[-_]?access[-_]?key))=)[^&#"\s]*`)
)

// Only classify the ID in a matching V4 POST envelope. Unknown policies
// stay on the ordinary review path. No signature or permissions are verified.
func ossPostResource(endpoint string, fields map[string]any) string {
	host := ossPostHost.FindStringSubmatch(endpoint)
	if host == nil || fields["x-oss-signature-version"] != "OSS4-HMAC-SHA256" {
		return ""
	}
	signature, _ := fields["x-oss-signature"].(string)
	if len(signature) != 64 {
		return ""
	}
	if _, err := hex.DecodeString(signature); err != nil {
		return ""
	}
	date, _ := fields["x-oss-date"].(string)
	issued, err := time.Parse("20060102T150405Z", date)
	if err != nil {
		return ""
	}
	credential, _ := fields["x-oss-credential"].(string)
	id := aliyunAKRegex.FindString(credential)
	if id == "" || credential != id+"/"+issued.Format("20060102")+"/"+host[2]+"/oss/aliyun_v4_request" {
		return ""
	}
	encoded, _ := fields["policy"].(string)
	if len(encoded) == 0 || len(encoded) > 16384 {
		return ""
	}
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return ""
	}
	var policy struct {
		Expiration time.Time `json:"expiration"`
		Conditions []any     `json:"conditions"`
	}
	if json.Unmarshal(raw, &policy) != nil || !policy.Expiration.After(issued) {
		return ""
	}
	required := map[string]bool{"bucket": true, "key": true, "content-type": true, "x-oss-credential": true, "x-oss-date": true, "x-oss-signature-version": true}
	bounded := false
	for _, condition := range policy.Conditions {
		var name, value string
		switch c := condition.(type) {
		case map[string]any:
			if len(c) != 1 {
				return ""
			}
			for k, v := range c {
				name = k
				value, _ = v.(string)
			}
		case []any:
			if len(c) != 3 {
				return ""
			}
			if c[0] == "content-length-range" {
				minimum, ok1 := c[1].(float64)
				maximum, ok2 := c[2].(float64)
				if !ok1 || !ok2 || minimum < 0 || maximum <= 0 || maximum < minimum {
					return ""
				}
				bounded = true
				continue
			}
			field, _ := c[1].(string)
			if c[0] != "eq" || !strings.HasPrefix(field, "$") {
				return ""
			}
			name = field[1:]
			value, _ = c[2].(string)
		default:
			return ""
		}
		if value == "" || (name == "bucket" && value != host[1]) || (name != "bucket" && fields[name] != value) {
			return ""
		}
		if name == "key" && (strings.Contains(value, "${") || strings.Contains(value, "*")) {
			return ""
		}
		delete(required, name)
	}
	if !bounded || len(required) != 0 {
		return ""
	}
	if policy.Expiration.Sub(issued) > 24*time.Hour {
		return "signed_resource_long"
	}
	return "signed_resource"
}

// Classify the URL before clipping the JSON. This checks structure, not the
// signature or the actual permissions of the signing account.
func signedResource(raw string, at time.Time) (id string, kinds []string) {
	if len(raw) > 16384 || !strings.HasPrefix(raw, "https://") && !strings.HasPrefix(raw, "http://") {
		return
	}
	u, err := url.Parse(raw)
	if err != nil || u.User != nil || u.Fragment != "" {
		return
	}
	host := strings.ToLower(u.Hostname())
	oss := ossHost.MatchString(host)
	if !oss && !s3Host.MatchString(host) {
		return
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return
	}
	scope := strings.Trim(u.Path, "/") == "" || strings.ContainsAny(u.Path, "*") || strings.Contains("/"+u.Path+"/", "/../")
	if !oss && (strings.HasPrefix(host, "s3.") || strings.HasPrefix(host, "s3-")) && !strings.Contains(strings.Trim(u.Path, "/"), "/") {
		scope = true
	}
	for k, v := range q {
		if len(v) != 1 || isSecretKey(k) || cloudSecretName.MatchString(k) || isPasswordKey(k) {
			return
		}
		switch strings.ToLower(k) {
		case "prefix", "list-type", "delimiter", "continuation-token", "acl", "policy", "uploads", "versions", "delete", "lifecycle", "cors", "website", "logging", "location":
			scope = true
		}
	}
	var seconds int64
	if oss && q.Has("OSSAccessKeyId") {
		if q.Get("Signature") == "" || q.Has("x-oss-credential") {
			return
		}
		expires, e := strconv.ParseInt(q.Get("Expires"), 10, 64)
		if e != nil || expires <= 0 {
			return
		}
		seconds = expires - at.Unix()
		id = q.Get("OSSAccessKeyId")
	} else {
		cred, date, expiry, sig, algorithm, service, end := "X-Amz-Credential", "X-Amz-Date", "X-Amz-Expires", "X-Amz-Signature", "X-Amz-Algorithm", "s3", "aws4_request"
		if oss {
			cred, date, expiry, sig, algorithm, service, end = "x-oss-credential", "x-oss-date", "x-oss-expires", "x-oss-signature", "x-oss-signature-version", "oss", "aliyun_v4_request"
		}
		parts := strings.Split(q.Get(cred), "/")
		if len(parts) != 5 || q.Get(sig) == "" || parts[2] == "" {
			return
		}
		if oss && q.Get(algorithm) != "OSS4-HMAC-SHA256" || !oss && q.Get(algorithm) != "AWS4-HMAC-SHA256" {
			return
		}
		issued, e := time.Parse("20060102T150405Z", q.Get(date))
		if e != nil {
			return
		}
		seconds, e = strconv.ParseInt(q.Get(expiry), 10, 64)
		if e != nil || seconds <= 0 {
			return
		}
		scope = scope || parts[1] != issued.Format("20060102") || parts[3] != service || parts[4] != end || strings.Contains(parts[2], "*")
		id = parts[0]
	}
	pattern := aliyunAKRegex
	if !oss {
		pattern = awsAKRegex
	}
	if id == "" || pattern.FindString(id) != id {
		return "", nil
	}
	if scope {
		kinds = append(kinds, "signed_resource_scope")
	}
	if seconds > 86400 {
		kinds = append(kinds, "signed_resource_long")
	}
	if len(kinds) == 0 {
		kinds = []string{"signed_resource"}
	}
	return
}

func (a *findingAggregator) inspectResource(value, path, field string, stats *responseStats) bool {
	if stats == nil || stats.occurred.IsZero() || isPasswordKey(field) || isSecretKey(field) || !strings.Contains(value, "?") {
		return false
	}
	if !strings.Contains(value, "LTAI") && !strings.Contains(value, "AKIA") && !strings.Contains(value, "ASIA") {
		return false
	}
	id, kinds := signedResource(value, stats.occurred)
	if len(kinds) == 0 {
		if u, err := url.Parse(value); err == nil && u.Host != "" {
			for k, vs := range u.Query() {
				if cloudSecretName.MatchString(k) || isSecretKey(k) {
					for _, v := range vs {
						if ev := secretEvidence(k, v); ev != "" {
							a.add(protocol.DirectionResponseBody, path, DetectedMatch{DataType: protocol.DataTypeSecretKey, KeyEvidence: ev, Level: protocol.LevelL4, MaskedSample: stats.mask(protocol.DataTypeSecretKey, v)})
						}
					}
				}
			}
		}
		return false
	}
	for _, kind := range kinds {
		a.add(protocol.DirectionResponseBody, path, DetectedMatch{DataType: kind, Level: protocol.LevelL2, MaskedSample: "[SIGNED_URL]", identifier: sha256.Sum256([]byte(id))})
	}
	// Keep unrelated findings, including credentials outside the signing parameters.
	u, _ := url.Parse(value)
	q := u.Query()
	for _, key := range []string{"OSSAccessKeyId", "Signature", "Expires", "x-oss-credential", "x-oss-signature", "x-oss-date", "x-oss-expires", "X-Amz-Credential", "X-Amz-Signature", "X-Amz-Date", "X-Amz-Expires"} {
		q.Del(key)
	}
	u.RawQuery = q.Encode()
	for _, m := range detectSensitiveInString(u.String(), field, stats) {
		a.add(protocol.DirectionResponseBody, path, m)
	}
	return true
}
