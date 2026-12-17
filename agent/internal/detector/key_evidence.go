package detector

import (
	"crypto/x509"
	"encoding/pem"
	"math"
	"regexp"
	"strings"
)

var (
	placeholderSecret = regexp.MustCompile("(?i)^(?:test|sample|example|dummy|demo|default|undefined|null|none|not[-_ ]?set|your[-_ ](?:api[-_ ])?(?:secret|key)(?:[-_ ]here)?|未配置|未设置|暂无|无|<your[-_ ]?(?:key|secret)>|\\$\\{[a-z_][a-z0-9_.-]*\\}|\\{\\{ *[a-z_][a-z0-9_.-]* *\\}\\})$")
	secretMetadata    = regexp.MustCompile("(?i)^(?:(?:is|has|enable|use)(?:secretkey|privatekey|appsecret|secret)|(?:secret|secretkey|privatekey|appsecret|clientsecret|apisecret|accesskeysecret|signingkey|masterkey|tokensecret|sk)(?:enabled|disabled|configured|isset|required|status|flag|set|length|version|updatedat|createdat|expired|expiresat|example|hint))$")
	metadataValue     = regexp.MustCompile("(?i)^(?:true|false|yes|no|on|off|enabled|disabled|active|inactive|configured|expired|已配置|启用|禁用|是|否|[0-9]{1,4}|[0-9]{10}|[0-9]{13})$")
	pemNewlines       = strings.NewReplacer("\\r\\n", "\n", "\\n", "\n", "\\r", "\n", "\r\n", "\n")
)

// Only a small classification is sent. Never send decoded bytes or parser errors.
func privateKeyEvidence(raw string) string {
	const fragment = "pem_fragment"
	// Bound local work on untrusted response bodies, including minified scripts.
	raw = raw[:min(len(raw), 8192)]
	end := strings.Index(raw, "-----END ")
	if end < 5 {
		return fragment
	}
	tail := raw[end+len("-----END "):]
	n := strings.Index(tail, "-----")
	if n < 0 || n > 32 || strings.Contains(raw[5:end], "-----BEGIN ") {
		return fragment
	}
	text := pemNewlines.Replace(raw[:end+len("-----END ")+n+5])
	// Multiline literals in a JS bundle can indent both the payload and the END line.
	lines := strings.Split(text, "\n")
	for i := range lines {
		lines[i] = strings.Trim(lines[i], " \t")
	}
	block, rest := pem.Decode([]byte(strings.Join(lines, "\n")))
	if block == nil || len(rest) != 0 || len(block.Bytes) == 0 {
		return fragment
	}
	if block.Type == "ENCRYPTED PRIVATE KEY" || block.Headers["Proc-Type"] == "4,ENCRYPTED" {
		return "pem_encrypted"
	}
	var err error
	switch block.Type {
	case "PRIVATE KEY":
		_, err = x509.ParsePKCS8PrivateKey(block.Bytes)
	case "RSA PRIVATE KEY":
		_, err = x509.ParsePKCS1PrivateKey(block.Bytes)
	case "EC PRIVATE KEY":
		_, err = x509.ParseECPrivateKey(block.Bytes)
	default:
		return fragment
	}
	if err != nil {
		return fragment
	}
	return "pem_parsed"
}

func secretEvidence(key, value string) string {
	if value == "" || placeholderSecret.MatchString(value) {
		return ""
	}
	name := strings.NewReplacer("_", "", "-", "").Replace(key)
	if secretMetadata.MatchString(name) && metadataValue.MatchString(value) {
		return ""
	}
	if strings.HasPrefix(value, "-----BEGIN ") {
		block, rest := pem.Decode([]byte(value))
		if block != nil && len(rest) == 0 {
			switch block.Type {
			case "PUBLIC KEY", "RSA PUBLIC KEY", "EC PUBLIC KEY", "CERTIFICATE":
				return ""
			}
		}
	}
	// Frequency and alphabet are indicators, never proof of validity or access.
	sample := value[:min(256, len(value))]
	var counts [256]int
	var upper, lower, digit, symbol bool
	for i := 0; i < len(sample); i++ {
		c := sample[i]
		if c < 33 || c > 126 {
			return "secret_weak"
		}
		counts[c]++
		switch {
		case c >= 'A' && c <= 'Z':
			upper = true
		case c >= 'a' && c <= 'z':
			lower = true
		case c >= '0' && c <= '9':
			digit = true
		default:
			symbol = true
		}
	}
	classes := 0
	for _, present := range []bool{upper, lower, digit, symbol} {
		if present {
			classes++
		}
	}
	entropy := 0.0
	for _, count := range counts {
		if count == 0 {
			continue
		}
		p := float64(count) / float64(len(sample))
		entropy -= p * math.Log2(p)
	}
	if len(value) >= 20 && classes >= 2 && entropy >= 3.5 {
		return "secret_complex"
	}
	if len(value) >= 8 && entropy >= 2.5 {
		return "secret_possible"
	}
	return "secret_weak"
}
