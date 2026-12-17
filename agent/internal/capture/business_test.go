package capture

import (
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"ocula/agent/internal/reporter"

	"encoding/json"
	"ocula/agent/internal/protocol"
	"strings"
	"testing"
)

func TestBusinessFields(t *testing.T) {
	fields := businessFields(`{"page":2,"password":"fixture-pass","token":{"page":1},"session":{"code":200},"customer":"private","data":{"menuList":[{"isPassword":0,"menuName":"订单管理","menuHref":"https://example.test?token=abc"}]},"authorization":"Bearer secret","code":"876543","status":"secret-token-012345","phone":"13812345678"}`, "application/json")
	b, err := json.Marshal(fields)
	if err != nil || string(b) != `{"data.menuList[0].isPassword":0,"data.menuList[0].menuName":"订单管理","page":2}` {
		t.Fatalf("unexpected fields: %s", b)
	}
	form := businessFields("page=3&limit=50&password=bad&token=bad", "application/x-www-form-urlencoded")
	if len(form) != 2 || form["page"] != "3" {
		t.Fatal(form)
	}
	if len(businessFields(`{"page":1`, "application/json")) > 0 || len(businessFields("page=3", "text/plain")) > 0 {
		t.Fatal("invalid payload")
	}
	e := protocol.IngestEvent{Business: &protocol.BusinessSnapshot{Request: fields}, HasBusiness: true}
	raw, _ := json.Marshal(e)
	if strings.Contains(string(raw), "menuName") || !strings.Contains(string(raw), "hasBusiness") {
		t.Fatal("first batch contained values or lacked availability")
	}
}

func TestBusinessRequest(t *testing.T) {
	headers := businessHeaders(http.Header{
		"Authorization": {"Bearer fixture"}, "Cookie": {"sid=fixture"}, "X-Api-Key": {"fixture"},
		"Accept":          {"application/json, text/plain, */*;q=0.9"},
		"Accept-Language": {"zh-CN,zh;q=0.9"}, "Accept-Encoding": {"gzip, br"},
		"Content-Type": {"application/json; charset=UTF-8"},
		"Connection":   {"keep-alive", "close"}, "Cache-Control": {"no-store, secret"},
		"Pragma": {"no-cache\r\n"}, "Referer": {"https://example.test/?token=fixture"},
	})
	if len(headers) != 4 || headers["accept-language"] == "" || headers["accept"] == "" || headers["content-type"] == "" || headers["accept-encoding"] == "" {
		t.Fatal("unexpected header projection")
	}
	fields := businessFields(`{"filters":{"status":"active","pageIndex":2,"userId":123},"title":" Bearer abc","currentPage":3}`, "application/json")
	if len(fields) != 3 || fields["filters.pageIndex"] != float64(2) {
		t.Fatal("unexpected business fields")
	}
}

func TestBusinessReceiptAfterReassembly(t *testing.T) {
	sink := newMemorySink()
	reassembler := NewHTTPStreamReassembler(StreamConfig{Ports: []uint16{8080}, RiskBusinessFields: true}, sink)
	body := `{"page":3,"password":"FixtureOnly"}`
	result := `{"data":{"total":35,"menuName":"订单管理","secret":"fixture-secret"}}`
	req := fmt.Sprintf("POST /api/orders HTTP/1.1\r\nHost: demo.example\r\nAccept-Encoding: gzip, br\r\nAuthorization: Bearer FixtureOnly\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
	res := fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", len(result), result)
	reassembler.ProcessPacket(buildEthIPv4TCPFrame("192.0.2.10", "192.0.2.11", 55111, 8080, 1000, 0x18, []byte(req), 0))
	reassembler.ProcessPacket(buildEthIPv4TCPFrame("192.0.2.11", "192.0.2.10", 8080, 55111, 5000, 0x18, []byte(res), 0))
	if len(sink.events) != 1 || !sink.events[0].HasBusiness || sink.events[0].EphemeralRaw != nil {
		t.Fatal("bad candidate")
	}
	fields := make(chan string, 1)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Content-Encoding") == "gzip" {
			gz, err := gzip.NewReader(r.Body)
			if err != nil {
				t.Error(err)
				return
			}
			defer gz.Close()
			b, _ := io.ReadAll(gz)
			if strings.Contains(string(b), "gzip, br") || strings.Contains(string(b), "FixtureOnly") || strings.Contains(string(b), `"businessEvidence"`) {
				t.Error("unexpected attachment")
			}
			io.WriteString(w, `{"ok":true,"accepted":1,"business":[{"id":"sample","index":0}]}`)
			return
		}
		b, _ := io.ReadAll(r.Body)
		fields <- string(b)
		io.WriteString(w, `{"stored":1}`)
	}))
	defer server.Close()
	rep := reporter.New(reporter.Config{Mode: "unified", ServerURL: server.URL, Token: "test", HTTPClient: server.Client()})
	if err := rep.SendBatch(context.Background(), sink.events); err != nil {
		t.Fatal(err)
	}
	select {
	case sample := <-fields:
		if !strings.Contains(sample, `"accept-encoding":"gzip, br"`) || !strings.Contains(sample, `"page":3`) || !strings.Contains(sample, `"data.total":35`) || strings.Contains(sample, "secret") || strings.Contains(sample, "FixtureOnly") {
			t.Fatal("incorrect projection")
		}
	default:
		t.Fatal("confirmed evidence not attached")
	}
}
