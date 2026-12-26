// Local-only EVE receiver. No packet data, query strings or client IDs cross the relay.
package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"regexp"
	"strings"
	"sync/atomic"
	"time"
)

type config struct {
	Server string
	Base   string
	route
	Routes []route
}
type route struct {
	Address   string
	Port      int
	Host      string
	Paths     []string
	Dedicated bool
}

func (c config) valid() bool {
	if endpointFor(c) == "" {
		return false
	}
	routes := c.Routes
	if len(routes) == 0 {
		if c.Dedicated {
			return false
		}
		routes = []route{c.route}
	} else if c.Address != "" || c.Port != 0 || c.Host != "" || len(c.Paths) > 0 {
		return false
	}
	for _, r := range routes {
		if net.ParseIP(r.Address).To4() == nil || r.Port < 1 || r.Port > 65535 || r.Host == "" || len(r.Paths) == 0 {
			return false
		}
		for _, p := range r.Paths {
			if !strings.HasPrefix(p, "/") || path.Clean(p) != p || (p == "/") != r.Dedicated {
				return false
			}
		}
	}
	return true
}

type event struct {
	Kind       string `json:"event_type"`
	Timestamp  string `json:"timestamp"`
	Flow       uint64 `json:"flow_id"`
	Src        string `json:"src_ip"`
	Dst        string `json:"dest_ip"`
	SourcePort int    `json:"src_port"`
	TargetPort int    `json:"dest_port"`
	Alert      struct {
		SID      int `json:"signature_id"`
		Severity int `json:"severity"`
	} `json:"alert"`
	HTTP struct {
		Host   string `json:"hostname"`
		Method string `json:"http_method"`
		URL    string `json:"url"`
		Status int    `json:"status"`
	} `json:"http"`
	Stats struct {
		Capture struct {
			Packets uint64 `json:"kernel_packets"`
			Drops   uint64 `json:"kernel_drops"`
		} `json:"capture"`
		Decoder struct {
			Packets uint64 `json:"pkts"`
		} `json:"decoder"`
		App struct {
			Tx struct {
				HTTP uint64 `json:"http"`
			} `json:"tx"`
		} `json:"app_layer"`
	} `json:"stats"`
}
type summary struct {
	Kind      string `json:"event_type"`
	Timestamp string `json:"timestamp"`
	Ref       string `json:"flow_id"`
	Port      int    `json:"dest_port"`
	Alert     struct {
		SID      int `json:"signature_id"`
		Severity int `json:"severity"`
	} `json:"alert"`
	HTTP struct {
		Host   string `json:"hostname"`
		Method string `json:"http_method,omitempty"`
		Status int    `json:"status,omitempty"`
	} `json:"http"`
}

// Attribute one outcome per EVE alert, even when several sites share a port.
func project(e event, c config) (summary, string) {
	var out summary
	at, err := time.Parse("2006-01-02T15:04:05.999999-0700", e.Timestamp)
	if err != nil {
		at, err = time.Parse(time.RFC3339Nano, e.Timestamp)
	}
	if err != nil || e.Kind != "alert" || e.Alert.SID <= 0 || e.Alert.Severity < 1 || e.Alert.Severity > 4 {
		return out, "invalid"
	}
	routes := c.Routes
	if len(routes) == 0 {
		routes = []route{c.route}
	}
	host := e.HTTP.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	reason := "address"
	for _, r := range routes {
		if e.Src != r.Address && e.Dst != r.Address {
			continue
		}
		if reason == "address" {
			reason = "port"
		}
		if !(e.Src == r.Address && e.SourcePort == r.Port || e.Dst == r.Address && e.TargetPort == r.Port) {
			continue
		}
		if host == "" || e.HTTP.URL == "" {
			return out, "protocol"
		}
		if !strings.EqualFold(host, r.Host) {
			if reason != "path" {
				reason = "domain"
			}
			continue
		}
		reason = "path"
		u, err := url.ParseRequestURI(e.HTTP.URL)
		if err != nil || u.IsAbs() || strings.ContainsAny(u.Path, "\\%;") || !strings.HasPrefix(u.Path, "/") || (u.Path != "/" && path.Clean(u.Path) != strings.TrimSuffix(u.Path, "/")) {
			return out, reason
		}
		for _, p := range r.Paths {
			if (p == "/" && r.Dedicated) || (len(p) > 1 && p[0] == '/' && (u.Path == p || strings.HasPrefix(u.Path, p+"/"))) {
				// These ET signatures identify a Go user agent alone. Keep them
				// visible as observations without feeding our own reports back.
				if e.Alert.Severity >= 3 {
					switch e.Alert.SID {
					case 2024897, 2060251, 2060252:
						return out, "client"
					}
				}
				return summarize(e, r, at), ""
			}
		}
	}
	return out, reason
}

func summarize(e event, c route, at time.Time) summary {
	var out summary
	out.Kind = "alert"
	out.Timestamp = at.UTC().Format(time.RFC3339Nano)
	out.Port = c.Port
	out.Ref = fmt.Sprintf("%x", sha256.Sum256([]byte(fmt.Sprintf("%s/%d/%s", c.Address, e.Flow, e.Timestamp))))
	out.Alert = e.Alert
	out.HTTP.Host = c.Host
	switch e.HTTP.Method {
	case "GET", "HEAD", "POST", "PATCH", "PUT", "DELETE", "OPTIONS":
		out.HTTP.Method = e.HTTP.Method
	}
	if e.HTTP.Status >= 100 && e.HTTP.Status <= 599 {
		out.HTTP.Status = e.HTTP.Status
	}
	return out
}

func file(name string) []byte {
	b, err := os.ReadFile(name)
	if err != nil {
		log.Fatal("missing ", name)
	}
	return b
}
func endpointFor(c config) string {
	if !regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9.-]*$`).MatchString(c.Server) ||
		!regexp.MustCompile(`^(/[a-zA-Z0-9_-]+)*$`).MatchString(c.Base) {
		return ""
	}
	return "https://" + c.Server + c.Base + "/api/v1/external-alerts?provider=suricata"
}
func main() {
	var c config
	if json.Unmarshal(file("config.json"), &c) != nil || !c.valid() {
		log.Fatal("invalid settings")
	}
	var roots *x509.CertPool
	if cert := file("web.crt"); len(cert) > 0 {
		roots = x509.NewCertPool()
		if !roots.AppendCertsFromPEM(cert) {
			log.Fatal("invalid certificate")
		}
	}
	key := strings.TrimSpace(string(file("feed")))
	if !strings.HasPrefix(key, "ocula_feed_") || len(key) != 75 {
		log.Fatal("invalid key")
	}
	client := http.Client{Timeout: 6 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	endpoint := endpointFor(c)
	request := func(url string, data any) (*http.Response, error) {
		b, err := json.Marshal(data)
		if err != nil {
			return nil, err
		}
		req, err := http.NewRequest("POST", url, bytes.NewReader(b))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Authorization", "Bearer "+key)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("User-Agent", "Ocula-IDS-Relay/1.0")
		return client.Do(req)
	}
	var added, duplicates atomic.Uint64
	post := func(batch []summary) bool {
		resp, err := request(endpoint, batch)
		if err != nil {
			return false
		}
		defer resp.Body.Close()
		if len(batch) == 0 {
			return resp.StatusCode == 400
		}
		var ack struct{ Added, Duplicates int }
		if resp.StatusCode != 200 || json.NewDecoder(resp.Body).Decode(&ack) != nil || ack.Added < 0 || ack.Duplicates < 0 || ack.Added+ack.Duplicates != len(batch) {
			return false
		}
		added.Add(uint64(ack.Added))
		duplicates.Add(uint64(ack.Duplicates))
		return true
	}
	if len(os.Args) == 2 && os.Args[1] == "--check" {
		// An empty batch authenticates but cannot create an alert.
		if !post([]summary{}) {
			log.Fatal("feed check failed")
		}
		log.Print("TLS and feed access verified")
		return
	}
	const socket = "../root/run/eve.sock"
	if err := os.Remove(socket); err != nil && !os.IsNotExist(err) {
		log.Fatal("stale socket")
	}
	conn, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: socket, Net: "unixgram"})
	if err != nil {
		log.Fatal("socket unavailable")
	}
	if os.Chmod(socket, 0620) != nil {
		log.Fatal("socket permissions")
	}
	var dropped, failed atomic.Uint64
	queue := make(chan summary, 512)
	go func() {
		for range time.Tick(3 * time.Second) {
			n := min(len(queue), 100)
			if n == 0 {
				continue
			}
			batch := make([]summary, n)
			for i := range batch {
				batch[i] = <-queue
			}
			ok := false
			for i := 0; i < 3; i++ {
				if post(batch) {
					ok = true
					break
				}
				failed.Add(1)
				time.Sleep(time.Duration(i+1) * time.Second)
			}
			if !ok {
				dropped.Add(uint64(n))
			}
		}
	}()
	// Keep telemetry separate so a slow console cannot block the EVE reader or alert queue.
	metrics := make(chan map[string]uint64, 1)
	go func() {
		for m := range metrics {
			resp, err := request(endpoint+"&metrics=1", m)
			if err != nil {
				log.Print("metrics connection failed")
				continue
			}
			resp.Body.Close()
			if resp.StatusCode != 200 {
				log.Printf("metrics rejected status=%d", resp.StatusCode)
			}
		}
	}()
	var last time.Time
	counts := map[string]uint64{"started": uint64(time.Now().Unix()), "hits": 0, "client": 0, "protocol": 0, "domain": 0, "path": 0, "port": 0, "address": 0, "invalid": 0}
	var excluded, malformed uint64
	buf := make([]byte, 256<<10)
	for {
		n, _, err := conn.ReadFromUnix(buf)
		if err != nil {
			log.Fatal("socket read failed")
		}
		var e event
		if json.Unmarshal(buf[:n], &e) != nil {
			malformed++
			continue
		}
		switch e.Kind {
		case "stats":
			s := e.Stats
			a, d := added.Load(), duplicates.Load()
			log.Printf("packets=%d kernel=%d kernelDrops=%d http=%d hits=%d excluded=%d client=%d protocol=%d address=%d port=%d domain=%d path=%d invalid=%d malformed=%d queued=%d sent=%d added=%d duplicates=%d failures=%d lost=%d", s.Decoder.Packets, s.Capture.Packets, s.Capture.Drops, s.App.Tx.HTTP, counts["hits"], excluded, counts["client"], counts["protocol"], counts["address"], counts["port"], counts["domain"], counts["path"], counts["invalid"], malformed, len(queue), a+d, a, d, failed.Load(), dropped.Load())
			if time.Since(last) >= time.Minute {
				m := map[string]uint64{"packets": s.Decoder.Packets, "kernelDrops": s.Capture.Drops, "http": s.App.Tx.HTTP, "queued": uint64(len(queue)), "added": a, "duplicates": d, "failures": failed.Load(), "lost": dropped.Load(), "malformed": malformed}
				for k, v := range counts {
					m[k] = v
				}
				select {
				case metrics <- m:
					last = time.Now()
				default:
				}
			}
		case "alert":
			counts["hits"]++
			item, reason := project(e, c)
			if reason != "" {
				counts[reason]++
				excluded++
				continue
			}
			select {
			case queue <- item:
			default:
				dropped.Add(1)
			}
		}
	}
}
