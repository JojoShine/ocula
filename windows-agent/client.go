package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"ocula/agent/collector"
	"ocula/agent/enroll"
)

type config struct {
	Intel   bool           `json:"intel,omitempty"`
	AutoIIS bool           `json:"autoIIS,omitempty"`
	Capture *captureConfig `json:"capture,omitempty"`

	Trust  *enroll.Trust     `json:"trust,omitempty"`
	Server string            `json:"server"`
	Token  string            `json:"token"`
	Events bool              `json:"events"`
	IIS    map[string]string `json:"iis"`
}

func readConfig(path string) (config, error) {
	var c config
	data, err := os.ReadFile(path)
	if err != nil {
		return c, err
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&c) != nil || decoder.Decode(new(any)) != io.EOF {
		return c, errors.New("invalid config.json")
	}
	return c, nil
}

type policy struct {
	Inventory bool `json:"windowsInventory,omitempty"`
	Host      bool `json:"host"`
	Logs      bool `json:"logs"`
	Discovery bool `json:"discovery"`
	Security  bool `json:"security"`
	Network   bool `json:"network"`
}
type reply struct {
	FlowEpoch, FlowAck, FlowReject string
	FlowDNS, FlowProcess           bool
	Reporting                      *collector.ReportingPolicy
	AgentTrust                     *enroll.Trust
	OK                             bool
	Policy                         *policy
	LogCollections                 []source
	LogSourceProbe                 *probe
	Accepted                       int
	LogBatch                       receipt
}
type fileStats struct {
	Path      string `json:"path"`
	State     string `json:"state"`
	Confirmed int    `json:"confirmedLines"`
	Skipped   int    `json:"skippedLines"`
	Retries   int    `json:"retries"`
}
type agent struct {
	network  *networkModule
	enrich   func(*snapshot, *counters, object)
	audit    auditCache
	hashes   chan object
	lastHash time.Time

	cfg                        config
	client                     *http.Client
	start                      time.Time
	ip                         net.IP
	prev                       counters
	policy                     policy
	stateDir                   string
	confirmed, failed, skipped int
	logState                   string
	sources                    []source
	files                      map[string]*fileStats
}

var siteName = regexp.MustCompile(`^[A-Za-z0-9_-]{1,48}$`)

func newAgent(c config, dir string) (*agent, error) {
	u, err := url.Parse(c.Server)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.ContainsAny(c.Token, " \r\n\t") || len(c.Token) < 16 {
		return nil, errors.New("expected HTTPS console URL and unified Agent token")
	}
	c.Server = strings.TrimRight(c.Server, "/")
	if c.Capture != nil && !c.Capture.valid() {
		return nil, errors.New("invalid capture adapter or HTTP ports")
	}
	if len(c.IIS) > 8 {
		return nil, errors.New("maximum 8 IIS sites")
	}
	seen := map[string]bool{}
	names := map[string]bool{}
	for name, dir := range c.IIS {
		key := strings.ToLower(filepath.Clean(dir))
		if !siteName.MatchString(name) || !filepath.IsAbs(dir) || strings.HasPrefix(dir, `\\`) || seen[key] || names[strings.ToLower(name)] {
			return nil, errors.New("expected unique local IIS directories and site aliases")
		}
		seen[key] = true
		names[strings.ToLower(name)] = true
	}
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if ca, err := os.ReadFile(filepath.Join(dir, "ca.pem")); err == nil {
		tlsCfg.RootCAs = x509.NewCertPool()
		if !tlsCfg.RootCAs.AppendCertsFromPEM(ca) {
			return nil, errors.New("invalid ca.pem")
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	} else if raw, err := os.ReadFile(filepath.Join(dir, "console.ocula")); err == nil {
		if c.Trust != nil {
			return nil, errors.New("重复配置控制台证书")
		}
		c.Trust, err = enroll.Profile(string(raw), c.Server)
		if err != nil {
			return nil, err
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	client := &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{TLSClientConfig: tlsCfg},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	if c.Trust != nil {
		if tlsCfg.RootCAs != nil {
			return nil, errors.New("重复配置控制台证书")
		}
		client, err = enroll.Client(c.Server, c.Trust, filepath.Join(dir, "state", "console-trust.json"), 20*time.Second)
		if err != nil {
			return nil, err
		}
	}
	return &agent{files: map[string]*fileStats{}, cfg: c, client: client, stateDir: filepath.Join(dir, "state"), start: time.Now(), logState: "waiting_source"}, nil
}

type responseError struct {
	path   string
	status int
}

func (e responseError) Error() string { return fmt.Sprintf("Ocula %s HTTP %d", e.path, e.status) }

var errInvalidReceipt = errors.New("invalid Ocula receipt")
var errNoPolicy = errors.New("no unified policy")

func (a *agent) post(ctx context.Context, path string, payload any) (reply, error) {
	var r reply
	body, err := json.Marshal(payload)
	if err != nil {
		return r, err
	}
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) {
		if tcp, ok := info.Conn.LocalAddr().(*net.TCPAddr); ok {
			a.ip = tcp.IP
		}
	}})
	req, err := http.NewRequestWithContext(ctx, "POST", a.cfg.Server+"/api/v1/"+path, bytes.NewReader(body))
	if err != nil {
		return r, errors.New("invalid request")
	}
	req.Header.Set("Authorization", "Bearer "+a.cfg.Token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := a.client.Do(req)
	if err != nil {
		return r, fmt.Errorf("Ocula connection failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return r, responseError{path, resp.StatusCode}
	}
	if json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&r) != nil || !r.OK {
		return r, errInvalidReceipt
	}
	if path == "agents/heartbeat" && r.Policy != nil {
		if err := enroll.Rotate(a.client, resp, r.AgentTrust); err != nil {
			log.Printf("保留原控制台证书，更新失败：%v", err)
		}
	}
	return r, nil
}

type object = map[string]any

const version = "win-0.6.2"

func (a *agent) heartbeat(ctx context.Context, sample func(counters, net.IP) (*snapshot, counters), events func() summary) (object, reply, error) {
	p := a.policy
	stats := object{"platform": "windows", "inventoryCapable": true, "intelEnabled": a.cfg.Intel, "eventsEnabled": a.cfg.Events, "smartLogs": len(a.cfg.IIS) > 0, "logSources": len(a.cfg.IIS) > 0,
		"queued": 0, "sentEvents": a.confirmed, "failedBatches": a.failed, "droppedCount": 0, "uptimeSec": int(time.Since(a.start).Seconds()),
		"modules": object{"applied": p, "networkState": "off", "iface": "", "ports": "", "captured": 0}}
	if p.Host {
		host, c := sample(a.prev, a.ip)
		if a.enrich != nil {
			a.enrich(host, &c, stats)
		}
		a.prev = c
		if p.Security {
			host.Events = events()
		}
		stats["host"] = host
	} else {
		a.prev = counters{}
	}
	if p.Logs {
		var files []*fileStats
		for _, src := range a.sources {
			if f := a.files[src.Path]; f != nil {
				files = append(files, f)
			}
		}
		if len(files) > 0 {
			stats["logCollections"] = files
		}
		stats["logCollection"] = object{"state": a.logState, "confirmedLines": a.confirmed, "skippedLines": a.skipped, "retries": a.failed}
	}
	payload := object{"mode": "unified", "version": version, "stats": stats}
	if a.network != nil {
		a.network.snapshot(a, payload, stats)
	}
	a.sources = nil // Stop reading logs if the console is unreachable or revokes this token.
	r, err := a.post(ctx, "agents/heartbeat", payload)
	if err == nil && r.Policy == nil {
		err = errNoPolicy
	}
	return payload, r, err
}

func (a *agent) tick(ctx context.Context, sample func(counters, net.IP) (*snapshot, counters), events func() summary) error {
	payload, r, err := a.heartbeat(ctx, sample, events)
	if err != nil {
		if a.network != nil {
			a.network.apply(ctx, reply{}, false)
			a.policy.Network = false
		}
		return err
	}
	return a.applyPolicy(ctx, payload, r)
}

func (a *agent) applyPolicy(ctx context.Context, payload object, r reply) error {
	p := *r.Policy
	p.Inventory = p.Host && p.Inventory
	p.Network = p.Network && a.network != nil
	if a.network != nil {
		a.network.apply(ctx, r, p.Network)
	}
	p.Security = p.Host && p.Security && a.cfg.Events
	p.Discovery = p.Discovery && len(a.cfg.IIS) > 0
	p.Logs = p.Logs && len(a.cfg.IIS) > 0
	a.policy = p
	if task := r.LogSourceProbe; task != nil && (task.Action == "verify" || task.Action == "discover" && p.Discovery) {
		payload["logSourceResult"] = a.inspect(*task)
		if _, err := a.post(ctx, "agents/heartbeat", payload); err != nil {
			return err
		}
	}
	a.logState = "waiting_source"
	if !p.Logs || len(r.LogCollections) == 0 {
		return nil
	}
	a.sources = r.LogCollections
	return a.drain(ctx)
}

func (a *agent) drain(ctx context.Context) error {
	if len(a.sources) == 0 {
		return nil
	}
	a.logState = "collecting"
	var result error
	for _, src := range a.sources {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		f := a.files[src.Path]
		if f == nil {
			f = &fileStats{Path: src.Path}
			a.files[src.Path] = f
		}
		before, skipped := a.confirmed, a.skipped
		if err := a.collect(ctx, src); err != nil {
			f.State = "error"
			a.logState = "error"
			f.Retries++
			a.failed++
			result = err
		} else {
			f.State = "collecting"
			f.Confirmed += a.confirmed - before
			f.Skipped += a.skipped - skipped
		}
	}
	return result
}
