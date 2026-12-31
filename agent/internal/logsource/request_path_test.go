package logsource

import (
	"ocula/agent/internal/protocol"
	"testing"
)

func TestPathEvidence(t *testing.T) {
	p, _ := newAccessParser(protocol.LogCollection{})
	ev, _ := p.parse(`{"time_iso8601":"2026-12-31T01:00:00Z","request":"GET /status HTTP/1.1","status":200,"host":"example.org","request_id":"0123456789abcdef","upstream_addr":"10.0.0.2:80, [fd00::1]:8090","upstream_status":"502, 200","upstream_response_time":"0.010, 0.011","request_time":"0.025"}`)
	r := ev.RequestPath
	if r == nil || len(r.RequestKey) != 64 || len(r.Attempts) != 2 || r.Attempts[1].IP != "fd00::1" || r.Attempts[0].Status != 502 || *r.Attempts[1].DurationMS != 11 || *r.DurationMS != 25 {
		t.Fatalf("%+v", r)
	}
	if nginxPath("token=secret", "bad", "-", "", "", "NaN") != nil {
		t.Fatal("unexpected metadata")
	}
	q := nginxPath("", "", "unix:/x, 10.0.0.1:80", "501, 200", "0.1", "0.2")
	if !q.Partial || q.Attempts[0].Status != 200 || q.Attempts[0].DurationMS != nil {
		t.Fatal("misaligned upstream")
	}
}

func TestNginxRequestPath(t *testing.T) {
	p, err := newAccessParser(protocol.LogCollection{NginxFormat: `$time_iso8601 $remote_addr $host "$request" $status "$upstream_addr" "$upstream_status" "$upstream_response_time" $request_id`})
	if err != nil {
		t.Fatal(err)
	}
	ev, _ := p.parse(`2026-12-31T01:00:00Z 192.0.2.10 example.org "GET /api/test HTTP/1.1" 200 "10.0.0.2:80 : 10.0.0.3:81" "502 : 200" "0.110 : 0.090" 1234567890abcdef`)
	r := ev.RequestPath
	if r == nil || len(r.Attempts) != 2 || r.Attempts[1].Status != 200 || *r.Attempts[1].DurationMS != 90 || len(r.RequestKey) != 64 {
		t.Fatalf("unexpected path: %+v", r)
	}
}
