package detector

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"ocula/agent/internal/protocol"
)

func TestChinaIDCardValidation(t *testing.T) {
	valid := []string{
		"110105199001010010",
		"110105199001010029",
		"11010519900101007X",
		"11010519900101007x",
	}
	for _, id := range valid {
		if !IsValidChinaIDCard(id) {
			t.Errorf("expected valid China ID %q", id)
		}
	}

	invalid := []string{
		"110105199001010011", // wrong checksum
		"110105199002300010", // invalid date Feb 30
		"010105199001010010", // starts with 0
		"12345678901234567",  // 17 digits
		"110105189901010010", // invalid century
	}
	for _, id := range invalid {
		if IsValidChinaIDCard(id) {
			t.Errorf("expected invalid China ID %q", id)
		}
	}
}

func TestBankCardLuhnValidation(t *testing.T) {
	if !IsValidBankCardLuhn("6222021001123459") {
		t.Error("expected valid Luhn bank card")
	}
	if IsValidBankCardLuhn("6222021001123458") {
		t.Error("expected invalid Luhn bank card")
	}
	if IsValidBankCardLuhn("4444444444444444") {
		t.Error("expected all-identical digits to be rejected")
	}
	if IsValidBankCardLuhn("1234567890123452") {
		t.Error("expected non-[3-6] prefix to be rejected")
	}
}

func TestAuthTypeAndActorHash(t *testing.T) {
	hBearer := http.Header{"Authorization": {"Bearer secret_token_123"}}
	authType, actor := InferAuthTypeAndActor(hBearer, "10.0.0.1")
	if authType != protocol.AuthTypeBearer || !strings.HasPrefix(actor, "act_") || strings.Contains(actor, "secret_token_123") {
		t.Fatalf("unexpected bearer auth: type=%s actor=%s", authType, actor)
	}

	hBasic := http.Header{"Authorization": {"Basic YWRtaW46cGFzcw=="}}
	authType, _ = InferAuthTypeAndActor(hBasic, "10.0.0.1")
	if authType != protocol.AuthTypeBasic {
		t.Fatalf("expected basic, got %s", authType)
	}

	hKey := http.Header{"X-Api-Key": {"k_12345"}}
	authType, _ = InferAuthTypeAndActor(hKey, "10.0.0.1")
	if authType != protocol.AuthTypeAPIKey {
		t.Fatalf("expected api_key, got %s", authType)
	}

	hCookie := http.Header{"Cookie": {"sid=abc"}}
	authType, _ = InferAuthTypeAndActor(hCookie, "10.0.0.1")
	if authType != protocol.AuthTypeCookie {
		t.Fatalf("expected cookie, got %s", authType)
	}

	authType, actor = InferAuthTypeAndActor(http.Header{}, "192.168.1.9")
	if authType != protocol.AuthTypeNone || !strings.HasPrefix(actor, "act_") || strings.Contains(actor, "192.168.1.9") {
		t.Fatalf("unexpected none auth: type=%s actor=%s", authType, actor)
	}
}

func TestManagementSignatureHeaderDoesNotReportPII(t *testing.T) {
	const phone = "13800138000"
	const card = "6222021001123459"
	signature := "a" + phone + "F" + card + strings.Repeat("b", 35)
	ex := HTTPExchange{
		RequestHeaders: http.Header{
			"X-Management-Signature": {signature},
			"X-Management-Nonce":     {"a" + phone + "b" + card + "abc"},
		},
	}
	event := BuildEvent(ex)
	if len(event.Findings) != 0 {
		t.Fatalf("signature produced PII findings: %+v", event.Findings)
	}
	if event.AuthType != protocol.AuthTypeNone {
		t.Fatalf("signature was treated as verified authentication: %s", event.AuthType)
	}
	if len(event.MaskedRequest.HeaderKeys) != 2 || event.MaskedRequest.HeaderKeys[1] != "x-management-signature" {
		t.Fatalf("management header names missing from request summary")
	}

	ex.RequestHeaders.Add("X-Management-Signature", phone)
	ex.RequestHeaders.Set("X-Contact", phone)
	ex.ResponseBody = `{"card":"` + card + `"}`
	event = BuildEvent(ex)
	if len(event.Findings) != 3 {
		t.Fatalf("expected three findings outside the digest: %+v", event.Findings)
	}
	for _, finding := range event.Findings {
		if finding.MatchedCount != 1 {
			t.Fatalf("expected one finding per field: %+v", finding)
		}
	}
}

func TestJSONMeasurementDoesNotReportPhoneFragment(t *testing.T) {
	findings, _, _ := InspectBodyText(
		`{"durationSum":11.13800138000,"phone":13800138000,"password":11.13800138000}`,
		protocol.DirectionResponseBody,
		DefaultMaxSnippetLen,
	)
	if len(findings) != 2 || findings[0].JSONPath != "$.password" || findings[0].DataType != protocol.DataTypePassword ||
		findings[1].JSONPath != "$.phone" || findings[1].DataType != protocol.DataTypeCNPhone {
		t.Fatalf("unexpected findings: %+v", findings)
	}
}

func TestAllSensitiveTypesDetectionAndZeroPlaintextRedline(t *testing.T) {
	secrets := map[string]string{
		"china_id_card": "110105199001010010",
		"bank_card":     "6222021001123459",
		"cn_phone":      "13800138000",
		"email":         "alice.zhang@demo-corp.example.com",
		"aliyun_ak":     "LTAI5tDemoFakeKey98765432",
		"aws_ak":        "AKIAIOSFODNN7EXAMPLE",
		"private_key":   "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA1234567890abcdef\n-----END RSA PRIVATE KEY-----",
		"jwt":           "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyXzEyMyJ9.SignaturePartAbCdEf123456",
		"password":      "SuperSecretPass!2026",
		"secret_key":    "UltraSecretSigningValue9988",
	}

	respObj := map[string]any{
		"items": []any{
			map[string]any{
				"idCard":   secrets["china_id_card"],
				"bankCard": secrets["bank_card"],
				"mobile":   secrets["cn_phone"],
				"email":    secrets["email"],
			},
			map[string]any{
				"idCard":   "110105199001010029",
				"bankCard": secrets["bank_card"],
				"mobile":   "13900139000",
				"email":    "bob.li@demo-corp.example.com",
			},
		},
		"cloud": map[string]any{
			"aliyunKey":       secrets["aliyun_ak"],
			"awsKey":          secrets["aws_ak"],
			"pem":             secrets["private_key"],
			"accessToken":     secrets["jwt"],
			"db_password":     secrets["password"],
			"accessKeySecret": secrets["secret_key"],
		},
	}
	respJSON, err := json.Marshal(respObj)
	if err != nil {
		t.Fatal(err)
	}

	ev := BuildEvent(HTTPExchange{
		OccurredAt: time.Date(2026, 12, 6, 5, 0, 0, 0, time.UTC),
		Host:       "API.Example.COM",
		Method:     "get",
		RawPath:    "/api/v1/customers",
		RawQuery:   "mobile=13800138000&token=" + secrets["jwt"] + "&password=" + secrets["password"],
		RequestHeaders: http.Header{
			"Content-Type": {"application/json"},
		},
		StatusCode:   200,
		ResponseBody: string(respJSON),
		SourceIP:     "10.1.2.3",
	})

	if ev.Host != "api.example.com" || ev.Method != "GET" {
		t.Fatalf("unexpected host/method normalization: host=%q method=%q", ev.Host, ev.Method)
	}
	if len([]rune(ev.MaskedResponseSnippet)) > DefaultMaxSnippetLen {
		t.Fatalf("maskedResponseSnippet exceeded %d chars: %d", DefaultMaxSnippetLen, len([]rune(ev.MaskedResponseSnippet)))
	}

	// Verify all 10 data types were detected with expected jsonPath & batch count.
	foundTypes := make(map[string]protocol.IngestFinding)
	for _, f := range ev.Findings {
		if f.Direction == protocol.DirectionResponseBody {
			foundTypes[f.DataType] = f
		}
	}
	for dt := range SensitiveLevelMap {
		f, ok := foundTypes[dt]
		if !ok {
			t.Errorf("expected response finding for dataType %q", dt)
			continue
		}
		if f.Level != SensitiveLevelMap[dt] {
			t.Errorf("dataType %q level = %q, want %q", dt, f.Level, SensitiveLevelMap[dt])
		}
	}

	if f := foundTypes[protocol.DataTypeChinaIDCard]; f.JSONPath != "$.items[*].idCard" || f.MatchedCount != 2 {
		t.Errorf("unexpected china_id_card finding: %+v", f)
	}
	if f := foundTypes[protocol.DataTypeCNPhone]; f.JSONPath != "$.items[*].mobile" || f.MatchedCount != 2 {
		t.Errorf("unexpected cn_phone finding: %+v", f)
	}

	// Serialize the entire outbound IngestEvent and assert ZERO plaintext secrets leak!
	outbound, err := json.Marshal(ev)
	if err != nil {
		t.Fatal(err)
	}
	outboundStr := string(outbound)

	forbiddenPlaintexts := []string{
		secrets["china_id_card"],
		"110105199001010029",
		secrets["bank_card"],
		secrets["cn_phone"],
		"13900139000",
		secrets["email"],
		"bob.li@demo-corp.example.com",
		secrets["aliyun_ak"],
		secrets["aws_ak"],
		"MIIEowIBAAKCAQEA1234567890abcdef",
		secrets["jwt"],
		"SignaturePartAbCdEf123456",
		secrets["password"],
		secrets["secret_key"],
	}
	for _, raw := range forbiddenPlaintexts {
		if strings.Contains(outboundStr, raw) {
			t.Errorf("CRITICAL REDLINE VIOLATION: outbound event JSON leaked plaintext %q\nJSON: %s", raw, outboundStr)
		}
	}
}

func TestEphemeralRawToggleAndTruncation(t *testing.T) {
	phone := "13800138000"
	idCard := "110105199001010010"
	password := "SuperSecretPass!2026"

	bigReqBody := `{"password":"` + password + `","pad":"` + strings.Repeat("A", 5000) + `"}`
	bigRespBody := `{"mobile":"` + phone + `","idCard":"` + idCard + `","blob":"` + strings.Repeat("B", 10000) + `"}`

	baseExchange := HTTPExchange{
		OccurredAt: time.Date(2026, 12, 6, 8, 0, 0, 0, time.UTC),
		Host:       "api.example.com",
		Method:     "POST",
		RawPath:    "/api/v1/customers/export",
		RawQuery:   "mobile=" + phone,
		RequestHeaders: http.Header{
			"Content-Type": {"application/json"},
		},
		RequestBody:  bigReqBody,
		StatusCode:   200,
		ResponseBody: bigRespBody,
		SourceIP:     "10.0.0.8",
	}

	// 1. IncludeEphemeralRaw == false -> EphemeralRaw must be nil even with findings.
	offEv := BuildEvent(baseExchange)
	if len(offEv.Findings) == 0 {
		t.Fatal("expected sensitive findings")
	}
	if offEv.EphemeralRaw != nil {
		t.Fatalf("expected EphemeralRaw == nil when IncludeEphemeralRaw is false, got %+v", offEv.EphemeralRaw)
	}

	// 2. IncludeEphemeralRaw == true, no sensitive findings -> EphemeralRaw must stay nil.
	cleanEv := BuildEvent(HTTPExchange{
		OccurredAt:          time.Date(2026, 12, 6, 8, 0, 0, 0, time.UTC),
		Host:                "api.example.com",
		Method:              "GET",
		RawPath:             "/api/v1/health",
		RequestHeaders:      http.Header{"Content-Type": {"application/json"}},
		StatusCode:          200,
		ResponseBody:        `{"status":"ok"}`,
		IncludeEphemeralRaw: true,
	})
	if len(cleanEv.Findings) != 0 {
		t.Fatalf("expected 0 findings for clean health check, got %+v", cleanEv.Findings)
	}
	if cleanEv.EphemeralRaw != nil {
		t.Fatalf("expected EphemeralRaw == nil when findings is empty, got %+v", cleanEv.EphemeralRaw)
	}

	// 3. IncludeEphemeralRaw == true with findings -> populated & truncated, while Masked* stays zero-plaintext.
	onExchange := baseExchange
	onExchange.IncludeEphemeralRaw = true
	onEv := BuildEvent(onExchange)

	if len(onEv.Findings) == 0 {
		t.Fatal("expected findings when IncludeEphemeralRaw is true")
	}
	if onEv.EphemeralRaw == nil {
		t.Fatal("expected EphemeralRaw to be populated when IncludeEphemeralRaw is true and findings exist")
	}
	if got := utf8.RuneCountInString(onEv.EphemeralRaw.RequestSnippet); got == 0 || got > MaxEphemeralRequestSnippet {
		t.Fatalf("RequestSnippet length out of range: got %d, want 1..%d", got, MaxEphemeralRequestSnippet)
	}
	if got := utf8.RuneCountInString(onEv.EphemeralRaw.ResponseSnippet); got == 0 || got > MaxEphemeralResponseSnippet {
		t.Fatalf("ResponseSnippet length out of range: got %d, want 1..%d", got, MaxEphemeralResponseSnippet)
	}

	var parsedReq struct {
		Method      string `json:"method"`
		RawPath     string `json:"rawPath"`
		Query       string `json:"query"`
		ContentType string `json:"contentType"`
		Body        string `json:"body"`
	}
	if err := json.Unmarshal([]byte(onEv.EphemeralRaw.RequestSnippet), &parsedReq); err != nil {
		t.Fatalf("expected RequestSnippet to be valid structured JSON: %v\nraw: %s", err, onEv.EphemeralRaw.RequestSnippet)
	}
	if parsedReq.Method != "POST" || parsedReq.RawPath != "/api/v1/customers/export" || parsedReq.Query != "mobile="+phone || parsedReq.ContentType != "application/json" {
		t.Fatalf("unexpected structured RequestSnippet fields: %+v", parsedReq)
	}
	if !strings.Contains(parsedReq.Body, password) {
		t.Errorf("expected RequestSnippet.body to contain raw request snippet, got %q", parsedReq.Body)
	}
	if !strings.Contains(onEv.EphemeralRaw.ResponseSnippet, phone) || !strings.Contains(onEv.EphemeralRaw.ResponseSnippet, idCard) {
		t.Errorf("expected ResponseSnippet to contain raw response snippet, got %q", onEv.EphemeralRaw.ResponseSnippet)
	}

	// Assert MaskedRequest, MaskedResponseSnippet, and Findings[].MaskedSample remain 100% zero-plaintext.
	maskedAuditPayload, err := json.Marshal(struct {
		RawPath               string                   `json:"rawPath"`
		MaskedRequest         protocol.MaskedRequest   `json:"maskedRequest"`
		MaskedResponseSnippet string                   `json:"maskedResponseSnippet"`
		Findings              []protocol.IngestFinding `json:"findings"`
	}{
		RawPath:               onEv.RawPath,
		MaskedRequest:         onEv.MaskedRequest,
		MaskedResponseSnippet: onEv.MaskedResponseSnippet,
		Findings:              onEv.Findings,
	})
	if err != nil {
		t.Fatal(err)
	}
	maskedAuditStr := string(maskedAuditPayload)
	for _, secret := range []string{phone, idCard, password} {
		if strings.Contains(maskedAuditStr, secret) {
			t.Errorf("CRITICAL REDLINE VIOLATION: Masked* fields leaked plaintext %q\nJSON: %s", secret, maskedAuditStr)
		}
	}
}
