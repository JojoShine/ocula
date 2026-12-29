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

func TestPhonesInTraceIdentifiers(t *testing.T) {
	const uuid = "e0c43961-cdef-41ca-b35c-a13812345678"
	event := BuildEvent(HTTPExchange{
		Host: "fixture.example",
		RequestHeaders: http.Header{
			"X-Request-Id": {uuid, "13812345678"},
			"X-Trace-Id":   {"abcde13812345678"},
			"Traceparent":  {"00-0123456789abcdefabcde13812345678-0123456789abcdef-01"},
		},
		ResponseBody: `{"id":"` + uuid + `","note":"` + uuid + ` phone 13912345678"}`,
	})
	if len(event.Findings) != 2 || event.ResponseDistinctPhoneCount == nil || *event.ResponseDistinctPhoneCount != 1 {
		t.Fatalf("unexpected phone findings: %+v", event.Findings)
	}
	for i, path := range []string{"$.header.x-request-id", "$.note"} {
		if f := event.Findings[i]; f.JSONPath != path || f.MatchedCount != 1 || f.DataType != "cn_phone" {
			t.Fatalf("expected only the independent phone at %s: %+v", path, f)
		}
	}
}

func TestPrivateKeyInDocumentation(t *testing.T) {
	const example = `if (!pem.startsWith("-----BEGIN PRIVATE KEY-----") || !pem.stripTrailing().endsWith("-----END PRIVATE KEY-----")) {}
String body = pem.replace("-----BEGIN PRIVATE KEY-----", "").replace("-----END PRIVATE KEY-----", "");`
	preview, _ := json.Marshal(map[string]string{"content": example})
	for _, body := range []string{example, string(preview), "-----BEGIN PRIVATE KEY-----[REDACTED]-----END PRIVATE KEY-----"} {
		if findings, _, _ := InspectBodyText(body, "response_body", 1024); len(findings) != 0 {
			t.Errorf("unexpected findings for PEM labels: %v", findings)
		}
	}

	const material = "MIIEpAIBAAKCAQEA7VZnSecretMaterial"
	for _, key := range []string{
		"-----BEGIN RSA PRIVATE KEY-----\n" + material + "\n-----END RSA PRIVATE KEY-----",
		"-----BEGIN OPENSSH PRIVATE KEY-----\\n" + material,
		"[REDACTED]\n-----BEGIN EC PRIVATE KEY-----\n" + material + "\n-----END EC PRIVATE KEY-----",
		"-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-256-CBC,0123\n\n" + material,
	} {
		findings, _, masked := InspectBodyText(example+"\n"+key, "response_body", 1024)
		if len(findings) != 1 || findings[0].DataType != "private_key" || findings[0].MatchedCount != 1 {
			t.Errorf("expected only the embedded private key: %v", findings)
		}
		if strings.Contains(masked, material) {
			t.Error("private key material was not masked")
		}
	}
}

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

func TestCredentialEvidenceIncludesFullRawPacketWithoutRedaction(t *testing.T) {
	const (
		authHeader = "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJhZG1pbiJ9.FullRawTokenSig1234"
		cookieVal  = "sid=raw_session_xyz; theme=dark"
		credential = "Fixture-Only!LongPassword"
		setCookie  = "session_id=srv_token_9988; HttpOnly; Path=/"
		reqBody    = `{"username":"admin","password":"` + credential + `"}`
		respBody   = `{"code":0,"token":"raw_access_token_777","user":{"email":"admin@example.com"}}`
	)
	ev := BuildEvent(HTTPExchange{
		Host:     "console.example.test",
		Method:   "POST",
		RawPath:  "/api/user/auth",
		RawQuery: "redirect=%2Fdashboard",
		RequestHeaders: http.Header{
			"Host":          {"console.example.test"},
			"Authorization": {authHeader},
			"Cookie":        {cookieVal},
			"Content-Type":  {"application/json"},
			"X-Trace-Id":    {"trace-001"},
		},
		RequestBody: reqBody,
		StatusCode:  200,
		ResponseHeaders: http.Header{
			"Content-Type": {"application/json"},
			"Set-Cookie":   {setCookie},
			"Server":       {"openresty"},
		},
		ResponseBody:        respBody,
		IncludeEphemeralRaw: true,
	})
	if len(ev.Findings) == 0 || ev.Findings[0].DataType != protocol.DataTypePassword || strings.Contains(ev.Findings[0].MaskedSample, credential) {
		t.Fatalf("expected password detection in masked metadata, got %+v", ev.Findings)
	}
	raw := ev.EphemeralRaw
	if raw == nil {
		t.Fatal("expected login/auth endpoint to preserve full EphemeralRaw without suppression")
	}
	if raw.RequestLine != "POST /api/user/auth?redirect=%2Fdashboard HTTP/1.1" {
		t.Fatalf("unexpected RequestLine: %q", raw.RequestLine)
	}
	if raw.QueryString != "redirect=%2Fdashboard" {
		t.Fatalf("unexpected QueryString: %q", raw.QueryString)
	}
	if raw.RequestHeaders["Authorization"] != authHeader || raw.RequestHeaders["Cookie"] != cookieVal || raw.RequestHeaders["X-Trace-Id"] != "trace-001" || raw.RequestHeaders["Host"] != "console.example.test" {
		t.Fatalf("expected all request headers preserved verbatim, got %+v", raw.RequestHeaders)
	}
	if raw.RequestBody != reqBody {
		t.Fatalf("expected verbatim RequestBody, got %q", raw.RequestBody)
	}
	if raw.ResponseStatus != 200 || raw.ResponseHeaders["Set-Cookie"] != setCookie || raw.ResponseHeaders["Server"] != "openresty" {
		t.Fatalf("expected verbatim response status/headers, got status=%d headers=%+v", raw.ResponseStatus, raw.ResponseHeaders)
	}
	if raw.ResponseBody != respBody {
		t.Fatalf("expected verbatim ResponseBody, got %q", raw.ResponseBody)
	}
	if !strings.Contains(raw.RequestSnippet, "POST /api/user/auth?redirect=%2Fdashboard HTTP/1.1\r\n") ||
		!strings.Contains(raw.RequestSnippet, "Authorization: "+authHeader+"\r\n") ||
		!strings.Contains(raw.RequestSnippet, "Cookie: "+cookieVal+"\r\n") ||
		!strings.HasSuffix(raw.RequestSnippet, "\r\n\r\n"+reqBody) {
		t.Fatalf("unexpected raw RequestSnippet:\n%s", raw.RequestSnippet)
	}
	if !strings.HasPrefix(raw.ResponseSnippet, "HTTP/1.1 200 OK\r\n") ||
		!strings.Contains(raw.ResponseSnippet, "Set-Cookie: "+setCookie+"\r\n") ||
		!strings.HasSuffix(raw.ResponseSnippet, "\r\n\r\n"+respBody) {
		t.Fatalf("unexpected raw ResponseSnippet:\n%s", raw.ResponseSnippet)
	}
	if raw.Truncated {
		t.Fatal("expected Truncated == false for normal-sized login packet")
	}
}

func TestRequestPacketPreviewContainsOnlyStructure(t *testing.T) {
	event := BuildEvent(HTTPExchange{
		Host: "fixture.example", Method: "POST", RawPath: "/api/auth/login",
		RequestHeaders: http.Header{"Content-Type": {"application/json"}, "Cookie": {"fixture-cookie"}},
		RequestBody:    `{"username":"fixture-user","password":"fixture-password","fixture-key":[{"token":"fixture-token"}]}`,
		StatusCode:     200, IncludeEphemeralRaw: true,
	})
	preview := event.MaskedRequest.BodyPreview
	if preview == nil || preview.Kind != "json" || !strings.Contains(preview.Shape, `"password":"[已遮蔽]"`) {
		t.Fatalf("expected readable and redacted request body, got %+v", preview)
	}
	if strings.Contains(preview.Shape, "fixture-") {
		t.Fatal("credentials must not be present in the masked request preview")
	}
	if event.EphemeralRaw == nil || !strings.Contains(event.EphemeralRaw.RequestBody, "fixture-password") || event.EphemeralRaw.RequestHeaders["Cookie"] != "fixture-cookie" {
		t.Fatalf("expected full unredacted EphemeralRaw alongside redacted BodyPreview, got %+v", event.EphemeralRaw)
	}
	form := buildRequestBodyPreview("username=fixture-user&password=fixture-password", "application/x-www-form-urlencoded")
	if form.Kind != "form" || !strings.Contains(form.Shape, `"password":"[已遮蔽]"`) || strings.Contains(form.Shape, "fixture-") {
		t.Fatal("expected only redacted form structure")
	}
	if raw := buildRequestBodyPreview("fixture-free-text", "text/plain"); raw.Kind != "omitted" || raw.Shape != "" {
		t.Fatal("unstructured text must be omitted from the preview")
	}
}

func TestEphemeralRawToggleAndTruncation(t *testing.T) {
	phone := "13800138000"
	idCard := "110105199001010010"
	bigReqBody := `{"mobile":"` + phone + `","pad":"` + strings.Repeat("A", MaxEphemeralFieldBytes+2048) + `"}`
	bigRespBody := `{"mobile":"` + phone + `","idCard":"` + idCard + `","blob":"` + strings.Repeat("B", MaxEphemeralFieldBytes+4096) + `"}`

	baseExchange := HTTPExchange{
		OccurredAt: time.Date(2026, 12, 6, 8, 0, 0, 0, time.UTC),
		Host:       "api.example.com",
		Method:     "POST",
		RawPath:    "/api/v1/customers/export",
		RawQuery:   "mobile=" + phone,
		RequestHeaders: http.Header{
			"Content-Type":  {"application/json"},
			"Authorization": {"Bearer raw-token-abc"},
		},
		RequestBody: bigReqBody,
		StatusCode:  200,
		ResponseHeaders: http.Header{
			"Content-Type": {"application/json"},
		},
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

	// 2. IncludeEphemeralRaw == true on ordinary API visit -> preserves full plaintext; static asset stays nil.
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
	if cleanEv.EphemeralRaw == nil || cleanEv.EphemeralRaw.ResponseBody != `{"status":"ok"}` {
		t.Fatalf("expected ordinary API visit to preserve plaintext EphemeralRaw, got %+v", cleanEv.EphemeralRaw)
	}

	staticEv := BuildEvent(HTTPExchange{
		OccurredAt:          time.Date(2026, 12, 6, 8, 0, 0, 0, time.UTC),
		Host:                "api.example.com",
		Method:              "GET",
		RawPath:             "/assets/app.bundle.js",
		StatusCode:          200,
		ResponseBody:        `console.log("ok")`,
		IncludeEphemeralRaw: true,
	})
	if staticEv.EphemeralRaw != nil {
		t.Fatalf("expected static asset request to omit EphemeralRaw, got %+v", staticEv.EphemeralRaw)
	}

	// 3. IncludeEphemeralRaw == true with >128KB bodies -> retains first 128KB and sets Truncated == true.
	onExchange := baseExchange
	onExchange.IncludeEphemeralRaw = true
	onEv := BuildEvent(onExchange)

	if len(onEv.Findings) == 0 {
		t.Fatal("expected findings when IncludeEphemeralRaw is true")
	}
	if onEv.EphemeralRaw == nil {
		t.Fatal("expected EphemeralRaw to be populated when IncludeEphemeralRaw is true and findings exist")
	}
	if !onEv.EphemeralRaw.Truncated {
		t.Fatal("expected Truncated == true for >128KB request/response bodies")
	}
	if len(onEv.EphemeralRaw.RequestBody) != MaxEphemeralFieldBytes {
		t.Fatalf("RequestBody len = %d, want %d", len(onEv.EphemeralRaw.RequestBody), MaxEphemeralFieldBytes)
	}
	if len(onEv.EphemeralRaw.ResponseBody) != MaxEphemeralFieldBytes {
		t.Fatalf("ResponseBody len = %d, want %d", len(onEv.EphemeralRaw.ResponseBody), MaxEphemeralFieldBytes)
	}
	if got := len(onEv.EphemeralRaw.RequestSnippet); got == 0 || got > MaxEphemeralRequestSnippet || !utf8.ValidString(onEv.EphemeralRaw.RequestSnippet) {
		t.Fatalf("RequestSnippet invalid or out of range: len=%d", got)
	}
	if got := len(onEv.EphemeralRaw.ResponseSnippet); got == 0 || got > MaxEphemeralResponseSnippet || !utf8.ValidString(onEv.EphemeralRaw.ResponseSnippet) {
		t.Fatalf("ResponseSnippet invalid or out of range: len=%d", got)
	}
	if !strings.HasPrefix(onEv.EphemeralRaw.RequestSnippet, "POST /api/v1/customers/export?mobile="+phone+" HTTP/1.1\r\n") {
		t.Errorf("unexpected RequestSnippet prefix: %q", onEv.EphemeralRaw.RequestSnippet[:80])
	}
	if !strings.Contains(onEv.EphemeralRaw.RequestBody, phone) {
		t.Errorf("expected RequestBody prefix to contain raw phone")
	}
	if !strings.Contains(onEv.EphemeralRaw.ResponseBody, phone) || !strings.Contains(onEv.EphemeralRaw.ResponseBody, idCard) {
		t.Errorf("expected ResponseBody prefix to contain raw phone and idCard")
	}
	if !strings.HasPrefix(onEv.EphemeralRaw.ResponseSnippet, "HTTP/1.1 200 OK\r\n") {
		t.Errorf("unexpected ResponseSnippet prefix: %q", onEv.EphemeralRaw.ResponseSnippet[:40])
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
	for _, secret := range []string{phone, idCard} {
		if strings.Contains(maskedAuditStr, secret) {
			t.Errorf("CRITICAL REDLINE VIOLATION: Masked* fields leaked plaintext %q\nJSON: %s", secret, maskedAuditStr)
		}
	}
}

func TestServerError5xxPreservesFullEphemeralRawWithoutFindings(t *testing.T) {
	largeBody := `{"code":500,"msg":"database timeout","detail":"` + strings.Repeat("x", 200*1024) + `"}`
	reqBody := `{"orderNo":"ORD-500","action":"submit","payload":"{raw}%20data"}`
	exchange := HTTPExchange{
		Host:       "api.example.test",
		Method:     "POST",
		RawPath:    "/api/v1/orders/submit",
		RawQuery:   "debug=1&token=raw-token-value",
		StatusCode: 500,
		RequestHeaders: http.Header{
			"Content-Type":  {"application/json"},
			"Authorization": {"Bearer raw-admin-token"},
			"Cookie":        {"sid=raw-cookie-500"},
		},
		RequestBody: reqBody,
		ResponseHeaders: http.Header{
			"Content-Type": {"application/json"},
			"X-Trace-Id":   {"trace-500-abc"},
		},
		ResponseBody:        largeBody,
		ResponseBytes:       len(largeBody),
		Salt:                "test-salt",
		IncludeEphemeralRaw: true,
	}

	ev := BuildEvent(exchange)
	if len(ev.Findings) != 0 || len(ev.SecuritySignals) != 0 {
		t.Fatalf("expected clean 500 event without findings/signals, got findings=%d signals=%d", len(ev.Findings), len(ev.SecuritySignals))
	}
	if ev.EphemeralRaw == nil {
		t.Fatal("expected HTTP 500 to populate full EphemeralRaw when IncludeEphemeralRaw is true")
	}
	if ev.EphemeralRaw.Truncated {
		t.Fatal("expected 200KB 500 response body to remain untruncated under 1MB limit")
	}
	if ev.EphemeralRaw.RequestHeaders["Authorization"] != "Bearer raw-admin-token" || ev.EphemeralRaw.RequestHeaders["Cookie"] != "sid=raw-cookie-500" {
		t.Fatalf("expected verbatim request headers on 500, got %+v", ev.EphemeralRaw.RequestHeaders)
	}
	if ev.EphemeralRaw.RequestBody != reqBody {
		t.Fatalf("expected verbatim request body, got %q", ev.EphemeralRaw.RequestBody)
	}
	if ev.EphemeralRaw.ResponseBody != largeBody {
		t.Fatalf("expected full 200KB response body, got len=%d want=%d", len(ev.EphemeralRaw.ResponseBody), len(largeBody))
	}

	exchange.IncludeEphemeralRaw = false
	offEv := BuildEvent(exchange)
	if offEv.EphemeralRaw != nil {
		t.Fatalf("expected nil EphemeralRaw when IncludeEphemeralRaw is false, got %+v", offEv.EphemeralRaw)
	}
}

func TestBuildEventTreatsMirroredCacheBusterAsMetadata(t *testing.T) {
	const synthetic = "6000000000000000004"
	if !IsValidBankCardLuhn(synthetic) {
		t.Fatal("test requires a Luhn-valid numeric fixture")
	}
	exchange := HTTPExchange{
		Host: "fixture.example", Method: "POST", RawPath: "/", StatusCode: 404,
		RawQuery:       "_cb=" + synthetic,
		RequestHeaders: http.Header{"Origin": {"https://fixture.example?_cb=" + synthetic}},
	}
	if findings := BuildEvent(exchange).Findings; len(findings) != 0 {
		t.Fatalf("mirrored cache buster created %v", findings)
	}

	exchange.RawQuery += "&cardNumber=" + synthetic
	findings := BuildEvent(exchange).Findings
	if len(findings) != 1 || findings[0].JSONPath != "$.query.cardNumber" || findings[0].DataType != protocol.DataTypeBankCard {
		t.Fatalf("independent card field must still be detected: %v", findings)
	}

	exchange.RawQuery = "_cb=" + synthetic
	exchange.RequestHeaders.Set("Origin", "https://other.example?_cb="+synthetic)
	if findings := BuildEvent(exchange).Findings; len(findings) != 2 {
		t.Fatalf("cross-host origin must not suppress either match: %v", findings)
	}
}

func TestResponseMediaTypeExcludesParameters(t *testing.T) {
	event := BuildEvent(HTTPExchange{
		Host: "fixture.example", Method: "GET", RawPath: "/main", StatusCode: 200,
		ResponseHeaders: http.Header{"Content-Type": {"Text/HTML; charset=UTF-8; boundary=sample"}},
	})
	if event.ResponseContentType != "text/html" {
		t.Fatal("expected the response media type without parameters")
	}
}

func TestStationCoordinatesNotPaymentCards(t *testing.T) {
	const n = "4532015112830366"
	body := `{"data":[{"staLat":"32.` + n + `","staLng":"120.` + n + `","cardNumber":"` + n + `"}]}`
	hits, _, preview := InspectBodyText(body, "response_body", 1024)
	if len(hits) != 1 || hits[0].JSONPath != "$.data[*].cardNumber" || hits[0].DataType != protocol.DataTypeBankCard || strings.Contains(preview, n) {
		t.Fatalf("unexpected station findings or unmasked sample: %v", hits)
	}
	for _, value := range []string{n, "90." + n, "32." + n + " text"} {
		if len(DetectSensitiveInString(value, "staLat")) != 1 {
			t.Fatal("only complete, in-range coordinates should be excluded")
		}
	}
}

func TestBusinessIDsNotPaymentCards(t *testing.T) {
	const n = "4111111111111111"
	for _, key := range []string{"activeDeptIds", "dept_id", "orgId", "orderNo", "requestId"} {
		hits, _, preview := InspectBodyText(`{"`+key+`":"`+n+`","paymentCard":"`+n+`","phone":"13812345678"}`, "response_body", 1024)
		if len(hits) != 2 || strings.Contains(preview, n) {
			t.Fatal(key, len(hits))
		}
		for _, f := range hits {
			if f.JSONPath == "$."+key {
				t.Fatal(key)
			}
		}
	}
}

func TestAdmissionStatusIsNotAPassword(t *testing.T) {
	for _, key := range []string{"isPass", "is_pass", "is-pass", "IS_PASS", "isPassword", "passStatus", "pass_flag", "pwdRequired", "passwordRetryCount"} {
		if isWeakPasswordFieldKey(key) {
			t.Fatal("status sent to password check")
		}
		body := `{"data":{"annexInfoVo":{"householdRegister":[{"` + key + `":1},{"` + key + `":"yes"}]}},"password":"example"}`
		hits, _, _ := InspectBodyText(body, protocol.DirectionResponseBody, 4096)
		if len(hits) != 1 || hits[0].DataType != protocol.DataTypePassword || hits[0].JSONPath != "$.password" {
			t.Fatal("status confused with genuine password")
		}
	}
}
