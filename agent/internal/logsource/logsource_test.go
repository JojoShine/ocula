package logsource

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"ocula/agent/internal/protocol"
)

func writeFixture(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestDiscoverFollowsNginxIncludesAndUsesCommonPaths(t *testing.T) {
	root := t.TempDir()
	conf := filepath.Join(root, "nginx.conf")
	custom := filepath.Join(root, "custom access.log")
	fallback := filepath.Join(root, "access.log")
	ignored := filepath.Join(root, "commented.log")
	writeFixture(t, conf, "http { include conf.d/*.conf; # access_log "+ignored+";\n }")
	writeFixture(t, filepath.Join(root, "conf.d/site.conf"), `server {
		access_log "`+custom+`" combined;
		location /health { access_log off; }
		location /syslog { access_log syslog:server=127.0.0.1; }
	}`)
	for _, path := range []string{custom, fallback, ignored} {
		writeFixture(t, path, "")
	}
	result := discover([]string{conf}, []string{custom, fallback})
	var got []string
	for _, entry := range result {
		got = append(got, entry.Path+":"+entry.Source)
	}
	want := []string{custom + ":nginx_config", fallback + ":common_path"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("sources = %v, want %v", got, want)
	}
}

func TestVerifyRecognizesAccessFormatWithoutReturningRawLog(t *testing.T) {
	path := filepath.Join(t.TempDir(), "manual.log")
	writeFixture(t, path, `192.0.2.1 - - [08/Dec/2026:12:00:01 +0800] "GET /search?token=do-not-return HTTP/1.1" 200 30 "-" "agent"`+"\n")
	result := verify(path)
	if result.Status != "verified" || result.Format != "combined" || result.SampledLines != 1 {
		t.Fatalf("verification = %+v", result)
	}
	encoded, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"do-not-return", "192.0.2.1", "/search"} {
		if strings.Contains(string(encoded), forbidden) {
			t.Fatalf("verification exposed a log field")
		}
	}
}

func TestVerifyRejectsUnrecognizedEmptyMissingAndNonRegularFiles(t *testing.T) {
	root := t.TempDir()
	text := filepath.Join(root, "text")
	empty := filepath.Join(root, "empty")
	writeFixture(t, text, "PRIVATE_SENTINEL\n")
	writeFixture(t, empty, "")
	for path, want := range map[string]string{
		text: "unsupported", empty: "empty", filepath.Join(root, "missing"): "missing", root: "not_regular",
	} {
		if got := verify(path).Status; got != want {
			t.Errorf("verify status = %q, want %q", got, want)
		}
	}
}

func TestVerifyRecognizesJSONAndDedicatedAccessLogs(t *testing.T) {
	for format, line := range map[string]string{
		"json":            `{"host":"example.test","request_method":"GET","status":204,"path":"/internal?a=secret","timestamp":"2026-12-08T14:00:00Z"}`,
		"haian_dedicated": "2026-12-08T14:00:00Z GET /health 200 upstream=- rt=0.001",
	} {
		path := filepath.Join(t.TempDir(), "access.log")
		writeFixture(t, path, line+"\n")
		if got := verify(path); got.Status != "verified" || got.Format != format {
			t.Errorf("verify = %+v, want format %q", got, format)
		}
	}
}

func TestCustomNginxLogFormatUsesConfiguredFields(t *testing.T) {
	dir := t.TempDir()
	conf := filepath.Join(dir, "nginx.conf")
	path := filepath.Join(dir, "gateway.log")
	writeFixture(t, conf, `http {
		log_format gateway 'vhost=$host ts=$time_iso8601 code=$status ' 'verb=$request_method uri=$request_uri';
		access_log "`+path+`" gateway;
	}`)
	source := protocol.LogCollection{NginxFormat: nginxLogFormat([]string{conf}, path)}
	parser, err := newAccessParser(source)
	if err != nil {
		t.Fatal(err)
	}
	event, format := parser.parse("vhost=example.test ts=2026-12-08T14:00:00Z code=202 verb=POST uri=/search?password=example")
	if format != "nginx" || event.Host != "example.test" || event.RawPath != "/search" || event.StatusCode != 202 {
		t.Fatalf("parser did not use Nginx log format: %+v %q", event, format)
	}
}

func TestJSONFieldMappingUsesLogHostAndKeepsMissingHostUnattributed(t *testing.T) {
	source := protocol.LogCollection{JSONFields: map[string]string{"timestamp": "ts", "method": "verb", "path": "route", "status": "code"}}
	parser, err := newAccessParser(source)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct{ input, host string }{
		{`{"ts":"2026-12-08T14:00:00Z","verb":"GET","route":"/health","code":204,"host":"example.test:81"}`, "example.test:81"},
		{`{"ts":"2026-12-08T14:00:00Z","verb":"GET","route":"/health","code":204}`, unknownLogHost},
	} {
		event, format := parser.parse(test.input)
		if format != "json" || event.Host != test.host || event.StatusCode != 204 {
			t.Errorf("parse = %+v %q", event, format)
		}
	}
}

func TestAccessPeerOnlyFromAddressField(t *testing.T) {
	const base = `{"time":"2026-12-08T14:00:00Z","method":"GET","path":"/ping","status":"200","http_x_forwarded_for":"8.8.8.8"`
	for _, test := range []struct{ format, line, ip string }{
		{"", base + `,"remote_addr":"2001:db8::1"}`, "2001:db8::1"},
		{"", base + `,"remote_addr":"192.0.2.1, 8.8.8.8"}`, ""},
		{"", base + "}", ""},
		{"", `192.0.2.3 - - [08/Dec/2026:14:00:00 +0000] "GET /ping HTTP/1.1" 200 12`, "192.0.2.3"},
		{`$remote_addr $time_iso8601 $request_method $uri $status`, "192.0.2.4 2026-12-08T14:00:00Z GET /ping 200", "192.0.2.4"},
		{`$http_x_forwarded_for $time_iso8601 $request_method $uri $status`, "8.8.8.8 2026-12-08T14:00:00Z GET /ping 200", ""},
	} {
		p, err := newAccessParser(protocol.LogCollection{NginxFormat: test.format})
		if err != nil {
			t.Fatal(err)
		}
		event, format := p.parse(test.line)
		var peer string
		if event.Quality != nil {
			peer = event.Quality.PeerIP
		}
		if format == "" || peer != test.ip || event.SourceIP != "" || event.EphemeralRaw != nil {
			t.Errorf("format %s peer %q, want %q", format, peer, test.ip)
		}
	}
}
