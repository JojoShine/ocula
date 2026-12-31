package detector

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"ocula/agent/internal/normalize"
	"ocula/agent/internal/protocol"
)

const (
	pemBegin                    = `-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----`
	DefaultMaxSnippetLen        = 1024
	MaxEphemeralFieldBytes      = 1024 * 1024
	MaxEphemeralRequestSnippet  = 128 * 1024
	MaxEphemeralResponseSnippet = 128 * 1024
)

var SensitiveLevelMap = map[string]string{
	protocol.DataTypeChinaIDCard: protocol.LevelL4,
	protocol.DataTypeBankCard:    protocol.LevelL4,
	protocol.DataTypeAliyunAK:    protocol.LevelL4,
	protocol.DataTypeAWSAK:       protocol.LevelL4,
	protocol.DataTypePrivateKey:  protocol.LevelL4,
	protocol.DataTypeJWT:         protocol.LevelL4,
	protocol.DataTypePassword:    protocol.LevelL4,
	protocol.DataTypeSecretKey:   protocol.LevelL4,
	protocol.DataTypeCNPhone:     protocol.LevelL3,
	protocol.DataTypeEmail:       protocol.LevelL2,
}

var (
	idCardWeights    = [17]int{7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2}
	idCardCheckCodes = [11]byte{'1', '0', 'X', '9', '8', '7', '6', '5', '4', '3', '2'}

	// Mask even incomplete blocks. Alert only on a payload prefix, not quoted PEM labels in code.
	pemPrivateKeyRegex      = regexp.MustCompile(`(?s)` + pemBegin + `.*?(?:-----END (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----|$)`)
	pemKeyMaterialRegex     = regexp.MustCompile(pemBegin + `(?:\s|\\[rn])*(?:Proc-Type: *4,ENCRYPTED\s+DEK-Info: *[\w,-]+\s+)?[A-Za-z0-9+/]{16}`)
	jwtRegex                = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`)
	aliyunAKRegex           = regexp.MustCompile(`\bLTAI[A-Za-z0-9]{12,26}\b`)
	awsAKRegex              = regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`)
	chinaIDCandidate        = regexp.MustCompile(`[1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx]`)
	businessIDKey           = regexp.MustCompile(`(?i)^(?:(?:active|parent|owner)?(?:dept|department|org|organization|tenant|menu|role|region|district|area|company|project|workflow|process|task|form|order|trace|request|transaction|record|serial|batch)(?:ids?|no|number)|timestamp)$`)
	bankCardCandidate       = regexp.MustCompile(`[3-6]\d{14,18}`)
	coordinateKey           = regexp.MustCompile(`(?i)^(?:(?:sta|station|bus)[_-]?)?(lat(?:itude)?|lng|lon(?:gitude)?)$`)
	coordinateDecimal       = regexp.MustCompile(`^[+-]?(\d{1,3})\.\d{15,19}$`)
	cnPhoneCandidate        = regexp.MustCompile(`1[3-9]\d{9}`)
	uuidToken               = regexp.MustCompile(`(?i)\b[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}\b`)
	traceIDHeader           = regexp.MustCompile(`(?i)^(?:x-)?(?:request|trace|correlation)-id$`)
	traceHex                = regexp.MustCompile(`(?i)^(?:[0-9a-f]{16}|[0-9a-f]{32})$`)
	traceParent             = regexp.MustCompile(`(?i)^00-[0-9a-f]{32}-[0-9a-f]{16}-[0-9a-f]{2}$`)
	emailRegex              = regexp.MustCompile(`\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b`)
	managementHeaderDigests = map[string]*regexp.Regexp{
		"x-management-signature": regexp.MustCompile(`(?i)^[0-9a-f]{64}$`),
		"x-management-nonce":     regexp.MustCompile(`(?i)^[0-9a-f]{32}$`),
	}

	passwordKeyRegex  = regexp.MustCompile(`(?i)(?:^|[_.-])(pass(?:word|wd)?|pwd|login_?pass|user_?pass|new_?pass(?:word|wd)?|old_?pass(?:word|wd)?|confirm_?pass(?:word|wd)?)(?:$|[_.-])`)
	passwordStatusKey = regexp.MustCompile(`(?i)^(?:ispass|(?:is|has|need|needs|require|requires|enable|disable|allow|use)(?:password|pwd|passwd)|(?:pass|password|passwd|pwd)(?:enabled|disabled|required|status|flag|switch|isset|expired|expiresat|updatedat|changedat|retrycount|errorcount)|(?:password|passwd|pwd)(?:minlength|maxlength|length|strength|set|policyid))$`)
	secretKeyRegex    = regexp.MustCompile(`(?i)(?:^|[_.-])(secret(?:_?key)?|access_?key_?secret|private_?key|api_?secret|client_?secret|app_?secret|signing_?key|master_?key|token_?secret|ak_?secret|sk)(?:$|[_.-])`)

	alreadyMaskedRegex = regexp.MustCompile(`(\*{3,}|\[REDACTED[^\]]*\])`)

	jsonKVSecretRegex  = regexp.MustCompile(`(?i)("(?:[A-Za-z0-9_.-]*(?:pass(?:word|wd)?|pwd|secret(?:_?key)?|private_?key|api_?secret|client_?secret|app_?secret|access_?key_?secret)[A-Za-z0-9_.-]*)"\s*:\s*")([^"\\]*(?:\\.[^"\\]*)*)(")`)
	sessionField       = regexp.MustCompile(`(?i)(?:token|session[-_]?id|authorization|cookie)$`)
	jsonSessionRegex   = regexp.MustCompile(`(?i)("[a-z0-9_.-]*(?:token|session[-_]?id|authorization|cookie)"\s*:\s*")([^"\\]*(?:\\.[^"\\]*)*")`)
	sessionLabel       = regexp.MustCompile(`(?i)(?:token|session[-_]?id|authorization|cookie)["']?\s*:`)
	queryKVSecretRegex = regexp.MustCompile(`(?i)(\b[A-Za-z0-9_.-]*(?:pass(?:word|wd)?|pwd|secret(?:_?key)?|api_?secret|client_?secret|access_?key_?secret|token|session[-_]?id|authorization|cookie)=)([^&\s]+)`)

	chinaIDExactRegex = regexp.MustCompile(`^[1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dX]$`)
	bankExactRegex    = regexp.MustCompile(`^[3-6]\d{12,18}$`)
)

type DetectedMatch struct {
	identifier   [32]byte
	KeyEvidence  string
	DataType     string
	Level        string
	MaskedSample string
}

func isDigitByte(b byte) bool {
	return b >= '0' && b <= '9'
}

func isAlphaNumByte(b byte) bool {
	return isDigitByte(b) || (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

func sha256Short(value string, length int) string {
	h := sha256.Sum256([]byte(value))
	hexStr := hex.EncodeToString(h[:])
	if length >= len(hexStr) {
		return hexStr
	}
	return hexStr[:length]
}

// camelToSnake splits lower->Upper transitions (e.g., dbPassword -> db_password)
// so camelCase field names match semantic key rules without false positives.
func camelToSnake(key string) string {
	if key == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(key) + 4)
	for i := 0; i < len(key); i++ {
		c := key[i]
		if i > 0 && c >= 'A' && c <= 'Z' {
			prev := key[i-1]
			if (prev >= 'a' && prev <= 'z') || (prev >= '0' && prev <= '9') {
				b.WriteByte('_')
			}
		}
		b.WriteByte(c)
	}
	return b.String()
}

// Audit decisions such as annexInfoVo.houseProperty.isPass are not passwords.
// Keep the redaction check independent from the finding.
func passStatus(key string) bool {
	return passwordStatusKey.MatchString(strings.ReplaceAll(strings.ReplaceAll(key, "_", ""), "-", ""))
}

func isPasswordKey(key string) bool {
	if key == "" {
		return false
	}
	return passwordKeyRegex.MatchString(key) || passwordKeyRegex.MatchString(camelToSnake(key))
}

func isSecretKey(key string) bool {
	if key == "" {
		return false
	}
	return cloudSecretName.MatchString(key) || secretKeyRegex.MatchString(key) || secretKeyRegex.MatchString(camelToSnake(key))
}

// IsValidChinaIDCard validates an 18-digit Mainland China ID card number
// including calendar birth date and GB 11643-1999 MOD 11-2 checksum.
func IsValidChinaIDCard(value string) bool {
	cleaned := strings.ToUpper(strings.TrimSpace(value))
	if !chinaIDExactRegex.MatchString(cleaned) {
		return false
	}
	year, err1 := strconv.Atoi(cleaned[6:10])
	month, err2 := strconv.Atoi(cleaned[10:12])
	day, err3 := strconv.Atoi(cleaned[12:14])
	if err1 != nil || err2 != nil || err3 != nil {
		return false
	}
	t := time.Date(year, time.Month(month), day, 0, 0, 0, 0, time.UTC)
	if t.Year() != year || int(t.Month()) != month || t.Day() != day {
		return false
	}

	sum := 0
	for i := 0; i < 17; i++ {
		sum += int(cleaned[i]-'0') * idCardWeights[i]
	}
	return cleaned[17] == idCardCheckCodes[sum%11]
}

// IsValidBankCardLuhn validates a bank/payment card number using Luhn mod-10.
func IsValidBankCardLuhn(value string) bool {
	var b strings.Builder
	b.Grow(len(value))
	for i := 0; i < len(value); i++ {
		c := value[i]
		if c != ' ' && c != '-' && c != '\t' {
			b.WriteByte(c)
		}
	}
	digits := b.String()
	if !bankExactRegex.MatchString(digits) {
		return false
	}
	allSame := true
	for i := 1; i < len(digits); i++ {
		if digits[i] != digits[0] {
			allSame = false
			break
		}
	}
	if allSame {
		return false
	}

	sum := 0
	shouldDouble := false
	for i := len(digits) - 1; i >= 0; i-- {
		d := int(digits[i] - '0')
		if shouldDouble {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		sum += d
		shouldDouble = !shouldDouble
	}
	return sum%10 == 0
}

// MaskValue performs mandatory irreversible masking aligned with web/src/lib/detector.ts.
func MaskValue(dataType, raw string) string {
	value := strings.TrimSpace(raw)
	if value == "" {
		return "[REDACTED]"
	}

	switch dataType {
	case protocol.DataTypeChinaIDCard:
		if len(value) >= 6 {
			return value[:3] + "*************" + value[len(value)-2:]
		}
		return "[REDACTED_ID]"
	case protocol.DataTypeBankCard:
		digits := stripSpacesDashes(value)
		if len(digits) >= 12 {
			return digits[:4] + "********" + digits[len(digits)-4:]
		}
		return "[REDACTED_CARD]"
	case protocol.DataTypeCNPhone:
		digits := onlyDigits(value)
		if len(digits) == 11 {
			return digits[:3] + "****" + digits[len(digits)-4:]
		}
		return "[REDACTED_PHONE]"
	case protocol.DataTypeEmail:
		atIdx := strings.IndexByte(value, '@')
		if atIdx > 0 {
			local := value[:atIdx]
			domain := value[atIdx+1:]
			prefixLen := 2
			if len(local) < prefixLen {
				prefixLen = len(local)
			}
			return local[:prefixLen] + "***@" + domain
		}
		return "[REDACTED_EMAIL]"
	case protocol.DataTypeAliyunAK, protocol.DataTypeAWSAK:
		if len(value) >= 8 {
			return value[:4] + "************" + value[len(value)-2:]
		}
		return "[REDACTED_AK]"
	case protocol.DataTypePrivateKey:
		return "-----BEGIN PRIVATE KEY-----[REDACTED]-----END PRIVATE KEY-----"
	case protocol.DataTypeJWT:
		return "eyJ***[REDACTED_JWT]***"
	case protocol.DataTypePassword:
		return "[REDACTED_PASSWORD]"
	case protocol.DataTypeSecretKey:
		return "[REDACTED_SECRET]"
	default:
		return "[REDACTED]"
	}
}

func stripSpacesDashes(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] != ' ' && s[i] != '-' {
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

func onlyDigits(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if isDigitByte(s[i]) {
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

func findBoundedMatches(s string, re *regexp.Regexp, rejectBoundary func(byte) bool) []string {
	indices := re.FindAllStringIndex(s, -1)
	if len(indices) == 0 {
		return nil
	}
	out := make([]string, 0, len(indices))
	for _, idx := range indices {
		start, end := idx[0], idx[1]
		if start > 0 && rejectBoundary(s[start-1]) {
			continue
		}
		if end < len(s) && rejectBoundary(s[end]) {
			continue
		}
		out = append(out, s[start:end])
	}
	return out
}

func replaceBoundedMatches(s string, re *regexp.Regexp, rejectBoundary func(byte) bool, repl func(string) string) string {
	indices := re.FindAllStringIndex(s, -1)
	if len(indices) == 0 {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	last := 0
	for _, idx := range indices {
		start, end := idx[0], idx[1]
		if start > 0 && rejectBoundary(s[start-1]) {
			continue
		}
		if end < len(s) && rejectBoundary(s[end]) {
			continue
		}
		b.WriteString(s[last:start])
		b.WriteString(repl(s[start:end]))
		last = end
	}
	b.WriteString(s[last:])
	return b.String()
}

// DetectSensitiveInString detects all sensitive patterns in a string value, optionally weighted by its field key.
func DetectSensitiveInString(raw string, fieldKey string) []DetectedMatch {
	return detectSensitiveInString(raw, fieldKey, nil)
}

// A long fractional part can independently pass Luhn. Never exempt whole numbers.
func isCardLikeCoordinate(raw, fieldKey string) bool {
	key := coordinateKey.FindStringSubmatch(fieldKey)
	if key == nil {
		return false
	}
	parts := coordinateDecimal.FindStringSubmatch(strings.TrimSpace(raw))
	if parts == nil {
		return false
	}
	limit := 180
	if strings.EqualFold(key[1][:3], "lat") {
		limit = 90
	}
	degrees, err := strconv.Atoi(parts[1])
	return err == nil && degrees < limit
}

func detectSensitiveInString(raw, fieldKey string, stats *responseStats) []DetectedMatch {
	var matches []DetectedMatch
	for _, span := range pemKeyMaterialRegex.FindAllStringIndex(raw, -1) {
		m := raw[span[0]:span[1]]
		matches = append(matches, DetectedMatch{
			KeyEvidence:  privateKeyEvidence(raw[span[0]:]),
			DataType:     protocol.DataTypePrivateKey,
			Level:        SensitiveLevelMap[protocol.DataTypePrivateKey],
			MaskedSample: stats.mask(protocol.DataTypePrivateKey, m),
		})
	}
	if raw == "" || alreadyMaskedRegex.MatchString(raw) {
		return matches
	}

	if fieldKey != "" {
		trimmed := strings.TrimSpace(raw)
		if isPasswordKey(fieldKey) && !passStatus(fieldKey) && len(trimmed) > 0 {
			matches = append(matches, DetectedMatch{
				DataType:     protocol.DataTypePassword,
				Level:        SensitiveLevelMap[protocol.DataTypePassword],
				MaskedSample: stats.mask(protocol.DataTypePassword, raw),
			})
		} else if len(matches) == 0 && isSecretKey(fieldKey) && len(trimmed) >= 4 {
			if evidence := secretEvidence(fieldKey, trimmed); evidence != "" {
				matches = append(matches, DetectedMatch{
					KeyEvidence:  evidence,
					DataType:     protocol.DataTypeSecretKey,
					Level:        SensitiveLevelMap[protocol.DataTypeSecretKey],
					MaskedSample: stats.mask(protocol.DataTypeSecretKey, raw),
				})
			}
		}

	}
	for _, m := range jwtRegex.FindAllString(raw, -1) {
		matches = append(matches, DetectedMatch{
			DataType:     protocol.DataTypeJWT,
			Level:        SensitiveLevelMap[protocol.DataTypeJWT],
			MaskedSample: stats.mask(protocol.DataTypeJWT, m),
		})
	}

	for _, m := range aliyunAKRegex.FindAllString(raw, -1) {
		matches = append(matches, DetectedMatch{
			DataType:     protocol.DataTypeAliyunAK,
			Level:        SensitiveLevelMap[protocol.DataTypeAliyunAK],
			identifier:   sha256.Sum256([]byte(m)),
			MaskedSample: stats.mask(protocol.DataTypeAliyunAK, m),
		})
	}

	for _, m := range awsAKRegex.FindAllString(raw, -1) {
		matches = append(matches, DetectedMatch{
			DataType:     protocol.DataTypeAWSAK,
			Level:        SensitiveLevelMap[protocol.DataTypeAWSAK],
			identifier:   sha256.Sum256([]byte(m)),
			MaskedSample: stats.mask(protocol.DataTypeAWSAK, m),
		})
	}

	validIDCards := make(map[string]struct{})
	for _, m := range findBoundedMatches(raw, chinaIDCandidate, isAlphaNumByte) {
		if IsValidChinaIDCard(m) {
			validIDCards[m] = struct{}{}
			matches = append(matches, DetectedMatch{
				DataType:     protocol.DataTypeChinaIDCard,
				Level:        SensitiveLevelMap[protocol.DataTypeChinaIDCard],
				MaskedSample: stats.mask(protocol.DataTypeChinaIDCard, m),
			})
		}
	}

	businessID := len(raw) >= 11 && businessIDKey.MatchString(strings.ReplaceAll(strings.ReplaceAll(fieldKey, "_", ""), "-", "")) && strings.Trim(raw, "0123456789,;| []\t") == ""
	for _, m := range findBoundedMatches(raw, bankCardCandidate, isDigitByte) {
		if businessID || isCardLikeCoordinate(raw, fieldKey) {
			continue
		}
		if _, isID := validIDCards[m]; isID {
			continue
		}
		if IsValidBankCardLuhn(m) {
			matches = append(matches, DetectedMatch{
				DataType:     protocol.DataTypeBankCard,
				Level:        SensitiveLevelMap[protocol.DataTypeBankCard],
				MaskedSample: stats.mask(protocol.DataTypeBankCard, m),
			})
		}
	}

	phoneText := raw
	if businessID {
		phoneText = ""
	} else if len(raw) >= 36 && strings.Contains(raw, "-") {
		phoneText = uuidToken.ReplaceAllString(raw, " ")
	}
	for _, m := range findBoundedMatches(phoneText, cnPhoneCandidate, isDigitByte) {
		if stats != nil {
			stats.phones[m] = struct{}{}
		}
		matches = append(matches, DetectedMatch{
			DataType:     protocol.DataTypeCNPhone,
			Level:        SensitiveLevelMap[protocol.DataTypeCNPhone],
			MaskedSample: stats.mask(protocol.DataTypeCNPhone, m),
		})
	}

	for _, m := range emailRegex.FindAllString(raw, -1) {
		matches = append(matches, DetectedMatch{
			DataType:     protocol.DataTypeEmail,
			Level:        SensitiveLevelMap[protocol.DataTypeEmail],
			MaskedSample: stats.mask(protocol.DataTypeEmail, m),
		})
	}

	return matches
}

// SanitizeText replaces all sensitive plaintext secrets and PII with irreversible masked forms.
func SanitizeText(input string) string {
	if input == "" {
		return ""
	}
	// Opaque refresh tokens have no reliable value signature. Do not
	// retain partial JSON or free text when the credential boundary is unknown.
	if sessionLabel.MatchString(input) {
		out := jsonSessionRegex.ReplaceAllString(input, `${1}[REDACTED_SECRET]"`)
		if sessionLabel.MatchString(jsonSessionRegex.ReplaceAllString(out, "")) {
			return "[REDACTED_SECRET]"
		}
		input = out
	}
	out := input
	if strings.ContainsAny(input, "?&") {
		out = signedParameter.ReplaceAllString(input, "${1}[REDACTED]")
	}

	// 1. PEM private keys
	out = pemPrivateKeyRegex.ReplaceAllStringFunc(out, func(m string) string {
		return MaskValue(protocol.DataTypePrivateKey, m)
	})
	// 2. JWTs
	out = jwtRegex.ReplaceAllStringFunc(out, func(m string) string {
		return MaskValue(protocol.DataTypeJWT, m)
	})
	// 3. Cloud AKs
	out = aliyunAKRegex.ReplaceAllStringFunc(out, func(m string) string {
		return MaskValue(protocol.DataTypeAliyunAK, m)
	})
	out = awsAKRegex.ReplaceAllStringFunc(out, func(m string) string {
		return MaskValue(protocol.DataTypeAWSAK, m)
	})
	// 4. Key-value secrets in JSON and query strings
	out = jsonKVSecretRegex.ReplaceAllString(out, `${1}[REDACTED_SECRET]${3}`)
	out = queryKVSecretRegex.ReplaceAllString(out, `${1}[REDACTED_SECRET]`)
	// 5. China ID cards (checksum validated)
	out = replaceBoundedMatches(out, chinaIDCandidate, isAlphaNumByte, func(m string) string {
		if IsValidChinaIDCard(m) {
			return MaskValue(protocol.DataTypeChinaIDCard, m)
		}
		return m
	})
	// 6. Bank cards (Luhn validated)
	out = replaceBoundedMatches(out, bankCardCandidate, isDigitByte, func(m string) string {
		if IsValidBankCardLuhn(m) {
			return MaskValue(protocol.DataTypeBankCard, m)
		}
		return m
	})
	// 7. China mobile phone numbers
	out = replaceBoundedMatches(out, cnPhoneCandidate, isDigitByte, func(m string) string {
		return MaskValue(protocol.DataTypeCNPhone, m)
	})
	// 8. Emails
	out = emailRegex.ReplaceAllStringFunc(out, func(m string) string {
		return MaskValue(protocol.DataTypeEmail, m)
	})

	return out
}

func truncateUTF8(s string, maxChars int) string {
	if maxChars <= 0 || len(s) == 0 {
		return ""
	}
	if utf8.RuneCountInString(s) <= maxChars {
		return s
	}
	runes := []rune(s)
	return string(runes[:maxChars])
}

type findingAggregator struct {
	seen  map[string]map[[32]byte]bool
	order []string
	items map[string]*protocol.IngestFinding
}

func newFindingAggregator() *findingAggregator {
	return &findingAggregator{
		items: make(map[string]*protocol.IngestFinding),
	}
}

func (a *findingAggregator) add(direction, jsonPath string, m DetectedMatch) {
	key := direction + "::" + jsonPath + "::" + m.DataType + "::" + m.KeyEvidence
	if direction == protocol.DirectionResponseBody && m.identifier != ([32]byte{}) {
		if a.seen == nil {
			a.seen = make(map[string]map[[32]byte]bool)
		}
		if a.seen[key] == nil {
			a.seen[key] = make(map[[32]byte]bool)
		}
		if a.seen[key][m.identifier] {
			return
		}
		a.seen[key][m.identifier] = true
	}
	if existing, ok := a.items[key]; ok {
		existing.MatchedCount++
		return
	}
	a.order = append(a.order, key)
	a.items[key] = &protocol.IngestFinding{
		Direction:    direction,
		JSONPath:     jsonPath,
		KeyEvidence:  m.KeyEvidence,
		DataType:     m.DataType,
		Level:        m.Level,
		MatchedCount: 1,
		MaskedSample: truncateUTF8(m.MaskedSample, 256),
	}
}

func (a *findingAggregator) merge(f protocol.IngestFinding) {
	key := f.Direction + "::" + f.JSONPath + "::" + f.DataType + "::" + f.KeyEvidence
	if existing, ok := a.items[key]; ok {
		existing.MatchedCount += f.MatchedCount
		return
	}
	a.order = append(a.order, key)
	cp := f
	a.items[key] = &cp
}

func (a *findingAggregator) list() []protocol.IngestFinding {
	out := make([]protocol.IngestFinding, 0, len(a.order))
	for _, k := range a.order {
		out = append(out, *a.items[k])
		if len(out) >= 500 {
			break
		}
	}
	return out
}

// InspectJSONPayload walks a parsed JSON tree, producing aggregated findings with
// normalized array jsonPaths (`[*]`), flattened key paths, and a deeply masked copy.
func InspectJSONPayload(payload any, direction string) (findings []protocol.IngestFinding, keys []string, masked any) {
	return inspectJSONPayload(payload, direction, nil)
}

func inspectJSONPayload(payload any, direction string, stats *responseStats) (findings []protocol.IngestFinding, keys []string, masked any) {
	agg := newFindingAggregator()
	keySet := make(map[string]struct{})
	keyOrder := make([]string, 0)

	inspectNumber := func(raw, path, fieldKey string) string {
		if isPasswordKey(fieldKey) {
			if passStatus(fieldKey) {
				return "[REDACTED_PASSWORD]"
			}
			masked := stats.mask(protocol.DataTypePassword, raw)
			agg.add(direction, path, DetectedMatch{
				DataType:     protocol.DataTypePassword,
				Level:        SensitiveLevelMap[protocol.DataTypePassword],
				MaskedSample: masked,
			})
			return masked
		}
		secret := isSecretKey(fieldKey)
		if len(raw) < 11 && !secret {
			return ""
		}
		// Decimal and exponent fragments of JSON numbers are not standalone identifiers.
		wholeDigits := !strings.ContainsAny(raw, ".eE")
		var numberPhones *responseStats
		if wholeDigits {
			numberPhones = stats
		}
		masked := ""
		if secret {
			masked = "[REDACTED_SECRET]"
		}
		for _, m := range detectSensitiveInString(raw, fieldKey, numberPhones) {
			if wholeDigits || m.DataType == protocol.DataTypeSecretKey {
				agg.add(direction, path, m)
				if masked == "" {
					masked = m.MaskedSample
				}
			}
		}
		return masked
	}

	var walk func(node any, path, fieldKey, uploadURL string) any
	walk = func(node any, path, fieldKey, uploadURL string) any {
		switch v := node.(type) {
		case string:
			if direction == protocol.DirectionResponseBody && agg.inspectResource(v, path, fieldKey, stats) {
				return "[SIGNED_URL]"
			}
			for _, m := range detectSensitiveInString(v, fieldKey, stats) {
				agg.add(direction, path, m)
			}
			if isPasswordKey(fieldKey) {
				return "[REDACTED_PASSWORD]"
			}
			if isSecretKey(fieldKey) {
				return "[REDACTED_SECRET]"
			}
			return SanitizeText(v)
		case json.Number:
			if masked := inspectNumber(v.String(), path, fieldKey); masked != "" {
				return masked
			}
			if safe := SanitizeText(v.String()); safe != v.String() {
				return safe
			}
			return v
		case float64:
			if masked := inspectNumber(strconv.FormatFloat(v, 'f', -1, 64), path, fieldKey); masked != "" {
				return masked
			}
			raw := strconv.FormatFloat(v, 'f', -1, 64)
			if safe := SanitizeText(raw); safe != raw {
				return safe
			}
			return v
		case []any:
			arrayPath := path + "[*]"
			out := make([]any, len(v))
			for i, item := range v {
				out[i] = walk(item, arrayPath, fieldKey, "")
			}
			return out
		case map[string]any:
			_, hasCredential := v["x-oss-credential"]
			formKind := ""
			if hasCredential && uploadURL != "" && stats != nil && !stats.incomplete {
				formKind = ossPostResource(uploadURL, v)
			}
			out := make(map[string]any, len(v))
			sortedKeys := make([]string, 0, len(v))
			for k := range v {
				sortedKeys = append(sortedKeys, k)
			}
			sort.Strings(sortedKeys)
			for _, k := range sortedKeys {
				nextPath := "$." + k
				if path != "$" {
					nextPath = path + "." + k
				}
				if _, seen := keySet[nextPath]; !seen && len(keyOrder) < 500 {
					keySet[nextPath] = struct{}{}
					keyOrder = append(keyOrder, truncateUTF8(nextPath, 256))
				}
				if formKind != "" {
					switch k {
					case "x-oss-credential":
						agg.add(direction, nextPath, DetectedMatch{DataType: formKind, Level: protocol.LevelL2, MaskedSample: "[SIGNED_POST]"})
						out[k] = "[SIGNED_POST]"
						continue
					case "policy", "x-oss-signature":
						// Opaque encodings can contain unrelated digit sequences.
						out[k] = "[REDACTED_SECRET]"
						continue
					}
				}
				var endpoint string
				if direction == protocol.DirectionResponseBody && k == "fields" && v["method"] == "POST" {
					endpoint, _ = v["url"].(string)
				}
				out[k] = walk(v[k], nextPath, k, endpoint)
				// Inspect before redacting so JWTs and nested findings remain detectable.
				if sessionField.MatchString(k) || k == "x-oss-signature" || (hasCredential && k == "policy") {
					out[k] = "[REDACTED_SECRET]"
				}
			}
			return out
		default:
			return node
		}
	}

	masked = walk(payload, "$", "", "")
	return agg.list(), keyOrder, masked
}

// InspectBodyText inspects a raw JSON or plain-text body, guaranteeing zero
// plaintext sensitive data in findings and maskedSnippet (clipped to maxSnippetLen, default 1024).
func InspectBodyText(bodyText string, direction string, maxSnippetLen int) (findings []protocol.IngestFinding, keys []string, maskedSnippet string) {
	return inspectBodyText(bodyText, direction, maxSnippetLen, nil)
}

func inspectBodyText(bodyText string, direction string, maxSnippetLen int, stats *responseStats) (findings []protocol.IngestFinding, keys []string, maskedSnippet string) {
	if maxSnippetLen <= 0 {
		maxSnippetLen = DefaultMaxSnippetLen
	}
	trimmed := strings.TrimSpace(bodyText)
	if trimmed == "" {
		return []protocol.IngestFinding{}, []string{}, ""
	}

	if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
		dec := json.NewDecoder(strings.NewReader(trimmed))
		dec.UseNumber()
		var parsed any
		if err := dec.Decode(&parsed); err == nil {
			f, k, masked := inspectJSONPayload(parsed, direction, stats)
			var buf bytes.Buffer
			enc := json.NewEncoder(&buf)
			enc.SetEscapeHTML(false)
			if err := enc.Encode(masked); err == nil {
				serialized := strings.TrimSpace(buf.String())
				sanitized := SanitizeText(serialized)
				return f, k, truncateUTF8(sanitized, maxSnippetLen)
			}
			if stats != nil {
				clear(stats.phones)
				clear(stats.hashes)
			}
		}
	}

	agg := newFindingAggregator()
	for _, m := range detectSensitiveInString(trimmed, "", stats) {
		agg.add(direction, "$raw", m)
	}
	sanitized := SanitizeText(trimmed)
	if (strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[")) &&
		(strings.Contains(trimmed, "\\u") || strings.Contains(trimmed, "x-oss-") || strings.Contains(trimmed, `"policy"`)) {
		sanitized = "[REDACTED_SECRET]"
	}
	return agg.list(), []string{}, truncateUTF8(sanitized, maxSnippetLen)
}

// InferAuthTypeAndActor identifies authType (`none|bearer|cookie|api_key|basic`)
// and returns an irreversible anonymized `actorHash`.
func InferAuthTypeAndActor(headers http.Header, sourceIP string) (authType string, actorHash string) {
	authHeader := strings.TrimSpace(headers.Get("Authorization"))
	cookieHeader := strings.TrimSpace(headers.Get("Cookie"))
	apiKeyHeader := strings.TrimSpace(headers.Get("X-Api-Key"))
	if apiKeyHeader == "" {
		apiKeyHeader = strings.TrimSpace(headers.Get("Api-Key"))
	}

	if authHeader != "" {
		lower := strings.ToLower(authHeader)
		if strings.HasPrefix(lower, "bearer ") {
			return protocol.AuthTypeBearer, "act_" + sha256Short("bearer:"+authHeader, 20)
		}
		if strings.HasPrefix(lower, "basic ") {
			return protocol.AuthTypeBasic, "act_" + sha256Short("basic:"+authHeader, 20)
		}
		return protocol.AuthTypeAPIKey, "act_" + sha256Short("auth:"+authHeader, 20)
	}
	if apiKeyHeader != "" {
		return protocol.AuthTypeAPIKey, "act_" + sha256Short("apikey:"+apiKeyHeader, 20)
	}
	if cookieHeader != "" {
		return protocol.AuthTypeCookie, "act_" + sha256Short("cookie:"+cookieHeader, 20)
	}

	ip := strings.TrimSpace(sourceIP)
	if ip != "" {
		return protocol.AuthTypeNone, "act_" + sha256Short("ip:"+ip, 20)
	}
	return protocol.AuthTypeNone, "act_anonymous"
}

var traceCredential = regexp.MustCompile(`(?i)\b(?:bearer|basic)\s+\S+|(?:token|password|passwd|secret|key|cookie|session|authorization)\s*[:=]\s*[^;]+`)

// HTTPExchange is the common normalized input from proxy, mirror, or HAR replay.
type HTTPExchange struct {
	AttackTrace         protocol.AttackTrace
	OccurredAt          time.Time
	Host                string
	Method              string
	RawPath             string
	RawQuery            string
	RequestHeaders      http.Header
	RequestBody         string
	StatusCode          int
	ResponseHeaders     http.Header
	ResponseBody        string
	ResponseBytes       int
	SourceIP            string
	Salt                string
	IncludeEphemeralRaw bool
	Truncated           bool
}

func truncateUTF8Bytes(s string, maxBytes int) (string, bool) {
	if maxBytes <= 0 {
		return "", len(s) > 0
	}
	if len(s) <= maxBytes {
		return s, false
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) && maxBytes-cut < utf8.UTFMax {
		cut--
	}
	return s[:cut], true
}

func flattenHeaders(h http.Header, fallbackHost string) map[string]string {
	out := make(map[string]string, len(h)+1)
	hasHost := false
	for k, vals := range h {
		if strings.EqualFold(k, "Host") {
			hasHost = true
		}
		if len(vals) == 0 {
			continue
		}
		sep := ", "
		if strings.EqualFold(k, "Cookie") {
			sep = "; "
		} else if strings.EqualFold(k, "Set-Cookie") {
			sep = "\n"
		}
		out[k] = strings.Join(vals, sep)
	}
	if !hasHost && strings.TrimSpace(fallbackHost) != "" {
		out["Host"] = strings.TrimSpace(fallbackHost)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func formatHTTPHeaders(h http.Header, fallbackHost string) string {
	var b strings.Builder
	hasHost := false
	keys := make([]string, 0, len(h))
	for k, vals := range h {
		if len(vals) == 0 {
			continue
		}
		if strings.EqualFold(k, "Host") {
			hasHost = true
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)
	if !hasHost && strings.TrimSpace(fallbackHost) != "" {
		b.WriteString("Host: ")
		b.WriteString(strings.TrimSpace(fallbackHost))
		b.WriteString("\r\n")
	}
	for _, k := range keys {
		for _, v := range h[k] {
			b.WriteString(k)
			b.WriteString(": ")
			b.WriteString(v)
			b.WriteString("\r\n")
		}
	}
	return b.String()
}

func isStaticAssetPath(rawPath string) bool {
	p := strings.ToLower(strings.TrimSpace(rawPath))
	if idx := strings.IndexByte(p, '?'); idx != -1 {
		p = p[:idx]
	}
	dot := strings.LastIndexByte(p, '.')
	if dot < 0 || dot < strings.LastIndexByte(p, '/') {
		return false
	}
	switch p[dot:] {
	case ".js", ".mjs", ".css", ".map", ".png", ".jpg", ".jpeg", ".gif", ".svg",
		".ico", ".webp", ".avif", ".woff", ".woff2", ".ttf", ".eot", ".otf",
		".mp4", ".mp3", ".webm", ".pdf", ".zip", ".gz", ".wasm":
		return true
	}
	return false
}

func buildEphemeralRaw(ex HTTPExchange, method, rawPath, rawQuery string, statusCode int) *protocol.EphemeralRaw {
	rawPathWithQuery := rawPath
	if rawQuery != "" {
		rawPathWithQuery = rawPath + "?" + rawQuery
	}
	requestLine := fmt.Sprintf("%s %s HTTP/1.1", method, rawPathWithQuery)
	fallbackHost := strings.TrimSpace(ex.Host)
	reqHeaders := flattenHeaders(ex.RequestHeaders, fallbackHost)
	resHeaders := flattenHeaders(ex.ResponseHeaders, "")

	reqBody, reqBodyTrunc := truncateUTF8Bytes(ex.RequestBody, MaxEphemeralFieldBytes)
	resBody, resBodyTrunc := truncateUTF8Bytes(ex.ResponseBody, MaxEphemeralFieldBytes)

	var reqBuf strings.Builder
	reqBuf.WriteString(requestLine)
	reqBuf.WriteString("\r\n")
	reqBuf.WriteString(formatHTTPHeaders(ex.RequestHeaders, fallbackHost))
	reqBuf.WriteString("\r\n")
	reqBuf.WriteString(reqBody)
	reqSnippet, _ := truncateUTF8Bytes(reqBuf.String(), MaxEphemeralRequestSnippet)

	var resBuf strings.Builder
	if statusText := http.StatusText(statusCode); statusText != "" {
		resBuf.WriteString(fmt.Sprintf("HTTP/1.1 %d %s\r\n", statusCode, statusText))
	} else {
		resBuf.WriteString(fmt.Sprintf("HTTP/1.1 %d\r\n", statusCode))
	}
	resBuf.WriteString(formatHTTPHeaders(ex.ResponseHeaders, ""))
	resBuf.WriteString("\r\n")
	resBuf.WriteString(resBody)
	resSnippet, _ := truncateUTF8Bytes(resBuf.String(), MaxEphemeralResponseSnippet)

	return &protocol.EphemeralRaw{
		RequestLine:     requestLine,
		RequestHeaders:  reqHeaders,
		QueryString:     rawQuery,
		RequestBody:     reqBody,
		ResponseStatus:  statusCode,
		ResponseHeaders: resHeaders,
		ResponseBody:    resBody,
		RequestSnippet:  reqSnippet,
		ResponseSnippet: resSnippet,
		Truncated:       ex.Truncated || reqBodyTrunc || resBodyTrunc,
	}
}

// A numeric cache buster repeated in a same-host Origin query is request metadata.
func mirroredCacheBuster(host string, query url.Values, headers http.Header) bool {
	values := query["_cb"]
	if len(values) != 1 || len(values[0]) != 19 {
		return false
	}
	for i := range values[0] {
		if !isDigitByte(values[0][i]) {
			return false
		}
	}
	var origins []string
	for name, values := range headers {
		if strings.EqualFold(name, "origin") {
			origins = append(origins, values...)
		}
	}
	if len(origins) != 1 {
		return false
	}
	raw := strings.TrimSpace(origins[0])
	origin, err := url.Parse(raw)
	return err == nil && (origin.Scheme == "http" || origin.Scheme == "https") &&
		origin.User == nil && origin.Host != "" && strings.EqualFold(origin.Host, host) &&
		(origin.EscapedPath() == "" || origin.EscapedPath() == "/") && !strings.Contains(raw, "#") &&
		origin.RawQuery == "_cb="+values[0]
}

func isReviewedPasswordPolicyResponse(host, method, path string, status int, body string) bool {
	if reviewedSite == "" || host != reviewedSite || (method != http.MethodGet && method != http.MethodPut) || path != "/api/system/system-config" || status != http.StatusOK {
		return false
	}
	var response struct {
		Data struct {
			PasswordPolicy string `json:"password_policy"`
		} `json:"data"`
	}
	if json.Unmarshal([]byte(body), &response) != nil {
		return false
	}
	switch response.Data.PasswordPolicy {
	case "basic", "standard", "strict":
		return true
	default:
		return false
	}
}

// BuildEvent turns a captured HTTP exchange into a protocol.IngestEvent.
func BuildEvent(ex HTTPExchange) protocol.IngestEvent {
	occurred := ex.OccurredAt
	if occurred.IsZero() {
		occurred = time.Now().UTC()
	} else {
		occurred = occurred.UTC()
	}

	host := strings.ToLower(strings.TrimSpace(ex.Host))
	if host == "" {
		host = "unknown"
	}
	method := strings.ToUpper(strings.TrimSpace(ex.Method))
	if method == "" {
		method = http.MethodGet
	}

	rawPath := ex.RawPath
	rawQuery := ex.RawQuery
	if idx := strings.IndexByte(rawPath, '?'); idx != -1 {
		if rawQuery == "" {
			rawQuery = rawPath[idx+1:]
		}
		rawPath = rawPath[:idx]
	}
	if rawPath == "" {
		rawPath = "/"
	}
	if !strings.HasPrefix(rawPath, "/") {
		rawPath = "/" + rawPath
	}

	normalizedPath := normalize.NormalizePath(rawPath)
	idTokenSample := normalize.ExtractPathIDTokenSample(rawPath, ex.Salt)
	authType, actorHash := InferAuthTypeAndActor(ex.RequestHeaders, ex.SourceIP)

	agg := newFindingAggregator()

	// 1. Inspect Query parameters
	queryKeys := make([]string, 0)
	queryKeySeen := make(map[string]struct{})
	maskedQueryParts := make([]string, 0)
	var repeatedCacheBuster bool
	if rawQuery != "" {
		if vals, err := url.ParseQuery(rawQuery); err == nil {
			repeatedCacheBuster = mirroredCacheBuster(ex.Host, vals, ex.RequestHeaders)
			names := make([]string, 0, len(vals))
			for k := range vals {
				names = append(names, k)
			}
			sort.Strings(names)
			for _, name := range names {
				if _, ok := queryKeySeen[name]; !ok && len(queryKeys) < 200 {
					queryKeySeen[name] = struct{}{}
					queryKeys = append(queryKeys, truncateUTF8(name, 128))
				}
				for _, val := range vals[name] {
					for _, m := range DetectSensitiveInString(val, name) {
						if repeatedCacheBuster && name == "_cb" && m.DataType == protocol.DataTypeBankCard {
							continue
						}
						agg.add(protocol.DirectionQuery, "$.query."+name, m)
					}
					var maskedVal string
					switch {
					case isPasswordKey(name):
						maskedVal = "[REDACTED_PASSWORD]"
					case isSecretKey(name):
						maskedVal = "[REDACTED_SECRET]"
					default:
						maskedVal = SanitizeText(val)
					}
					maskedQueryParts = append(maskedQueryParts, name+"="+maskedVal)
				}
			}
		} else {
			maskedQueryParts = append(maskedQueryParts, SanitizeText(rawQuery))
		}
	}

	// 2. Inspect non-auth request headers
	headerKeys := make([]string, 0)
	headerKeySeen := make(map[string]struct{})
	contentType := ""
	if ex.RequestHeaders != nil {
		names := make([]string, 0, len(ex.RequestHeaders))
		for k := range ex.RequestHeaders {
			names = append(names, k)
		}
		sort.Strings(names)
		for _, k := range names {
			lower := strings.ToLower(k)
			if _, ok := headerKeySeen[lower]; !ok && len(headerKeys) < 200 {
				headerKeySeen[lower] = struct{}{}
				headerKeys = append(headerKeys, truncateUTF8(lower, 128))
			}
			joined := strings.Join(ex.RequestHeaders[k], ", ")
			if contentType == "" && lower == "content-type" {
				contentType = joined
			}
			if lower == "authorization" || lower == "cookie" {
				continue
			}
			values := []string{joined}
			digest := managementHeaderDigests[lower]
			isTraceID := traceIDHeader.MatchString(lower)
			if digest != nil || isTraceID || lower == "traceparent" {
				values = ex.RequestHeaders[k]
			}
			for _, value := range values {
				// A complete signature or nonce is opaque, even if it contains a run of digits.
				if digest != nil && digest.MatchString(strings.TrimSpace(value)) {
					continue
				}
				opaqueTrace := (isTraceID && traceHex.MatchString(strings.TrimSpace(value))) ||
					(lower == "traceparent" && traceParent.MatchString(strings.TrimSpace(value)))
				for _, m := range DetectSensitiveInString(value, k) {
					if opaqueTrace && m.DataType == protocol.DataTypeCNPhone {
						continue
					}
					if repeatedCacheBuster && lower == "origin" && m.DataType == protocol.DataTypeBankCard {
						continue
					}
					agg.add(protocol.DirectionHeader, "$.header."+lower, m)
				}
			}
		}
	}

	// 3. Inspect Request Body
	reqFindings, reqKeys, _ := InspectBodyText(ex.RequestBody, protocol.DirectionRequestBody, DefaultMaxSnippetLen)
	for _, f := range reqFindings {
		agg.merge(f)
	}

	// 4. Inspect Response Body
	stats := &responseStats{occurred: occurred, phones: make(map[string]struct{}), hashes: make(map[string]struct{}), incomplete: ex.Truncated}
	resFindings, resKeys, maskedSnippet := inspectBodyText(ex.ResponseBody, protocol.DirectionResponseBody, DefaultMaxSnippetLen, stats)
	phoneCount := len(stats.phones)
	knownPolicy := isReviewedPasswordPolicyResponse(host, method, rawPath, ex.StatusCode, ex.ResponseBody)
	var artifactDigest string
	for _, f := range resFindings {
		if f.DataType == protocol.DataTypePrivateKey && f.JSONPath == "$raw" &&
			!ex.Truncated && ex.StatusCode == 200 && (strings.HasSuffix(rawPath, ".js") || strings.HasSuffix(rawPath, ".mjs")) {
			if artifactDigest == "" {
				artifactDigest = sha256Short(ex.ResponseBody, 64)
			}
			f.ArtifactSHA256 = artifactDigest
		}
		if knownPolicy && f.JSONPath == "$.data.password_policy" && f.DataType == protocol.DataTypePassword {
			clear(stats.hashes)
			stats.incomplete = true
			continue
		}
		agg.merge(f)
	}

	statusCode := ex.StatusCode
	if statusCode < 100 || statusCode > 599 {
		statusCode = 200
	}

	respBytes := ex.ResponseBytes
	if respBytes < 0 {
		respBytes = 0
	}
	if respBytes == 0 && len(ex.ResponseBody) > 0 {
		respBytes = len(ex.ResponseBody)
	}

	findings := agg.list()
	responseType, _, _ := mime.ParseMediaType(ex.ResponseHeaders.Get("Content-Type"))
	if len(responseType) > 128 || !strings.Contains(responseType, "/") {
		responseType = ""
	}
	securitySignals := DetectWebSecuritySignals(
		rawPath,
		rawQuery,
		authType,
		ex.RequestHeaders,
		contentType,
		ex.RequestBody,
		statusCode,
		ex.ResponseBody,
		responseType,
	)
	var traversalResponse *protocol.TraversalResponse
	var attackRequestID string
	var trace *protocol.AttackTrace
	if slices.ContainsFunc(securitySignals, func(signal protocol.SecuritySignal) bool {
		switch signal.SignalType {
		case protocol.SignalPathTraversal, protocol.SignalCmdInjectionOrSSRF, protocol.SignalXSSPayload, protocol.SignalSQLiPayload:
			return true
		}
		return false
	}) {
		trace = &ex.AttackTrace
		trace.UserAgent = truncateUTF8(SanitizeText(traceCredential.ReplaceAllString(ex.RequestHeaders.Get("User-Agent"), "[masked]")), 1024)
		trace.XFF = strings.Join(ex.RequestHeaders.Values("X-Forwarded-For"), ",")
		if len(trace.XFF) > 1024 {
			trace.XFF = "invalid"
		}
		trace.RealIP = strings.Join(ex.RequestHeaders.Values("X-Real-IP"), ",")
		if len(trace.RealIP) > 64 {
			trace.RealIP = "invalid"
		}
		trace.RequestID = truncateUTF8(ex.RequestHeaders.Get("X-Request-Id"), 128)
		trace.Traceparent = truncateUTF8(ex.RequestHeaders.Get("Traceparent"), 128)
		var id [16]byte
		if _, err := rand.Read(id[:]); err == nil {
			attackRequestID = hex.EncodeToString(id[:])
		}
		if slices.ContainsFunc(securitySignals, func(s protocol.SecuritySignal) bool { return s.SignalType == protocol.SignalPathTraversal }) {
			traversalResponse = assessTraversalResponse(ex, rawPath, rawQuery)
		}
	}

	var ephemeralRaw *protocol.EphemeralRaw
	shouldBuildRaw := len(findings) > 0 || len(securitySignals) > 0 || (statusCode >= 500 && statusCode <= 599) ||
		(method != http.MethodOptions && !isStaticAssetPath(rawPath))
	if ex.IncludeEphemeralRaw && shouldBuildRaw {
		ephemeralRaw = buildEphemeralRaw(ex, method, rawPath, rawQuery, statusCode)
	}

	return protocol.IngestEvent{
		OccurredAt:               occurred.Format(time.RFC3339Nano),
		Host:                     truncateUTF8(host, 255),
		Method:                   truncateUTF8(method, 16),
		RawPath:                  truncateUTF8(SanitizeText(rawPath), 4096),
		NormalizedPath:           truncateUTF8(normalizedPath, 1024),
		StatusCode:               statusCode,
		AuthType:                 authType,
		SourceIP:                 truncateUTF8(strings.TrimSpace(ex.SourceIP), 64),
		ActorHash:                truncateUTF8(actorHash, 128),
		ResponseBytes:            respBytes,
		ResponseContentType:      responseType,
		TrafficFingerprint:       trafficFingerprint(ex),
		ResponseValueHashes:      stats.values(),
		ResponseValuesIncomplete: stats.incomplete,
		IDTokenSample:            idTokenSample,
		Findings:                 findings,
		SecuritySignals:          securitySignals,
		Quality:                  protocol.NetworkQuality(ex.AttackTrace.PeerIP, strings.Join(ex.RequestHeaders.Values("X-Forwarded-For"), ","), strings.Join(ex.RequestHeaders.Values("X-Real-IP"), ","), ex.RequestHeaders.Get("User-Agent")),
		AttackTrace:              trace,
		AttackRequestID:          attackRequestID,
		TraversalResponse:        traversalResponse,
		MaskedRequest: protocol.MaskedRequest{
			QueryKeys:   queryKeys,
			HeaderKeys:  headerKeys,
			MaskedQuery: truncateUTF8(SanitizeText(strings.Join(maskedQueryParts, "&")), 2048),
			ContentType: truncateUTF8(contentType, 256),
			BodyPreview: buildRequestBodyPreview(ex.RequestBody, contentType),
		},
		MaskedResponseSnippet: maskedSnippet,
		EphemeralRaw:          ephemeralRaw,
		RequestKeys:           reqKeys,
		ResponseKeys:          resKeys,

		ResponseDistinctPhoneCount: &phoneCount,
	}
}
