package detector

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"ocula/agent/internal/protocol"
)

func TestOSSPostUpload(t *testing.T) {
	const id = "LTAI5tDemoFakeKey98765432"
	const credential = id + "/20270115/cn-test/oss/aliyun_v4_request"
	const endpoint = "https://photos.oss-cn-test.aliyuncs.com/"
	const date = "20270115T080000Z"
	const expiry = "2027-01-15T08:30:00.000Z"
	signature := strings.Repeat("ab", 32)
	build := func(url, expires, keyOp string, mixed, truncated bool) protocol.IngestEvent {
		t.Helper()
		policy, err := json.Marshal(map[string]any{"expiration": expires, "conditions": []any{
			map[string]string{"bucket": "photos"}, map[string]string{"x-oss-credential": credential},
			map[string]string{"x-oss-date": date}, map[string]string{"x-oss-signature-version": "OSS4-HMAC-SHA256"},
			[]any{keyOp, "$key", "files/item.txt"}, []any{"eq", "$content-type", "text/plain"},
			[]any{"content-length-range", 1, 4000}, []any{"eq", "$x-oss-forbid-overwrite", "true"},
			[]any{"eq", "$success_action_status", "200"},
		}})
		if err != nil {
			t.Fatal(err)
		}
		encoded := base64.StdEncoding.EncodeToString(policy)
		fields := map[string]string{"key": "files/item.txt", "content-type": "text/plain", "x-oss-forbid-overwrite": "true",
			"x-oss-signature-version": "OSS4-HMAC-SHA256", "x-oss-credential": credential, "x-oss-date": date,
			"x-oss-signature": signature, "policy": encoded, "success_action_status": "200"}
		if mixed {
			fields["accessKeySecret"] = "fictionalValue01234567"
		}
		body, err := json.Marshal(map[string]any{"contentUpload": map[string]any{"url": url, "method": "POST", "fields": fields}})
		if err != nil {
			t.Fatal(err)
		}
		event := BuildEvent(HTTPExchange{Host: "fixture.example", Method: "POST", StatusCode: 201, OccurredAt: time.Unix(1800000000, 0), ResponseBody: string(body), Truncated: truncated})
		for _, raw := range []string{signature, encoded[:32], id, "fictionalValue"} {
			if strings.Contains(event.MaskedResponseSnippet, raw) {
				t.Error("form data retained in snippet")
			}
		}
		return event
	}
	for _, tc := range []struct {
		url, expires, op string
		cut              bool
		want             string
	}{
		{endpoint, expiry, "eq", false, "signed_resource"},
		{endpoint, "2027-01-16T08:00:00Z", "eq", false, "signed_resource"},
		{endpoint, "2027-01-16T08:00:01Z", "eq", false, "signed_resource_long"},
		{endpoint, expiry, "starts-with", false, "aliyun_ak"},
		{endpoint, expiry, "eq", true, "aliyun_ak"},
		{endpoint, "bad-date", "eq", false, "aliyun_ak"},
		{"https://other.oss-cn-test.aliyuncs.com/", expiry, "eq", false, "aliyun_ak"},
		{"https://photos.oss-cn-test.aliyuncs.com.example.net/", expiry, "eq", false, "aliyun_ak"},
	} {
		f := build(tc.url, tc.expires, tc.op, false, tc.cut).Findings
		if len(f) != 1 || f[0].DataType != tc.want || f[0].JSONPath != "$.contentUpload.fields.x-oss-credential" {
			t.Errorf("expected %s on credential, got %v", tc.want, f)
		}
	}
	mixed := build(endpoint, expiry, "eq", true, false).Findings
	if len(mixed) != 2 || mixed[0].DataType != "secret_key" || mixed[1].DataType != "signed_resource" {
		t.Error("failed to separate key secret from signed form")
	}
	partial := BuildEvent(HTTPExchange{Host: "fixture.example", StatusCode: 201, Truncated: true,
		ResponseBody: `{"fields":{"x-oss-signature":"` + signature})
	if strings.Contains(partial.MaskedResponseSnippet, signature) {
		t.Error("incomplete form retained signature")
	}
}

func TestSignedResources(t *testing.T) {
	const id = "LTAI5tDemoFakeKey98765432"
	const root = "https://photos.oss-cn-test.aliyuncs.com/"
	const query = "?OSSAccessKeyId=" + id + "&Expires=1800003600&Signature=exampleSignature"
	const v4 = "?x-oss-signature-version=OSS4-HMAC-SHA256&x-oss-credential=" + id + "%2F20270115%2Fcn-test%2Foss%2Faliyun_v4_request&x-oss-date=20270115T080000Z&x-oss-expires=900&x-oss-signature=exampleSignature"
	build := func(values ...string) protocol.IngestEvent {
		rows := make([]map[string]string, len(values))
		for i, v := range values {
			rows[i] = map[string]string{"sitePhoto": v}
		}
		body, err := json.Marshal(map[string]any{"data": rows})
		if err != nil {
			t.Fatal(err)
		}
		return BuildEvent(HTTPExchange{Host: "fixture.example", StatusCode: 200, OccurredAt: time.Unix(1800000000, 0), ResponseBody: string(body)})
	}
	photos := make([]string, 231)
	for i := range photos {
		photos[i] = root + "file.jpg" + query
	}
	event := build(photos...)
	if len(event.Findings) != 1 || event.Findings[0].DataType != "signed_resource" || event.Findings[0].MatchedCount != 1 || strings.Contains(event.MaskedResponseSnippet, "exampleSignature") {
		t.Fatal("expected one masked asset ID for 231 links")
	}
	for _, tc := range []struct{ v, kind string }{
		{root + "file" + v4, "signed_resource"},
		{root + "file" + strings.Replace(v4, "expires=900", "expires=86400", 1), "signed_resource"},
		{root + "file" + strings.Replace(v4, "expires=900", "expires=86401", 1), "signed_resource_long"},
		{root + "file" + strings.Replace(query, "1800003600", "1800086400", 1), "signed_resource"},
		{"https://s3.amazonaws.com/bucket?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20270115%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Date=20270115T080000Z&X-Amz-Expires=3600&X-Amz-Signature=exampleSignature", "signed_resource_scope"},
		{"https://photos.s3.amazonaws.com/f?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20270115%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Date=20270115T080000Z&X-Amz-Expires=3600&X-Amz-Signature=exampleSignature", "signed_resource"},
		{root + "file" + strings.Replace(query, "1800003600", "1800090000", 1), "signed_resource_long"},
		{root + query, "signed_resource_scope"}, {root + "file" + query + "&prefix=docs", "signed_resource_scope"},
		{root + "file" + strings.Replace(v4, "oss%2F", "sts%2F", 1), "signed_resource_scope"},
		{"https://photos.oss-cn-test.aliyuncs.com.fake.test/file" + query, "aliyun_ak"},
		{root + "file" + query + "&Signature=other", "aliyun_ak"},
		{root + "file" + strings.Replace(query, "Signature", "other", 1), "aliyun_ak"},
	} {
		f := build(tc.v).Findings
		if len(f) != 1 || f[0].DataType != tc.kind {
			t.Errorf("expected %s, got %v", tc.kind, f)
		}
	}
	f := build(photos[0], id, id, "LTAI5tDemoFakeKey98765433").Findings
	if len(f) != 2 || f[1].DataType != "aliyun_ak" || f[1].MatchedCount != 2 {
		t.Fatal("mixed or repeated identifiers counted incorrectly")
	}
	leak := build(photos[0] + "&AccessKeySecret=fictionalValue01234567")
	found := false
	for _, m := range leak.Findings {
		if m.DataType == "secret_key" {
			found = true
		}
	}
	if !found || strings.Contains(leak.MaskedResponseSnippet, "fictionalValue") {
		t.Fatal("missed or disclosed embedded secret")
	}
	for _, name := range []string{"AccessKeySecret", "aws_secret_access_key"} {
		body, err := json.Marshal(map[string]string{"sitePhoto": photos[0], name: "fictionalValue01234567"})
		if err != nil {
			t.Fatal(err)
		}
		mixed := BuildEvent(HTTPExchange{Host: "fixture.example", StatusCode: 200, OccurredAt: time.Unix(1800000000, 0), ResponseBody: string(body)})
		found := false
		for _, f := range mixed.Findings {
			if f.DataType == "secret_key" && f.KeyEvidence != "secret_weak" {
				found = true
			}
		}
		if !found || strings.Contains(mixed.MaskedResponseSnippet, "fictionalValue") {
			t.Fatalf("missing or unmasked %s", name)
		}
	}
}
