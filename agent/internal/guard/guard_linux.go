package guard

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

const (
	configDir  = "/etc/ocula/guard"
	runtimeDir = "/run/ocula-guard"
	maxPolicy  = 128 << 10
)

func readJSON(r io.Reader, n int64, v any) error {
	raw, err := io.ReadAll(io.LimitReader(r, n+1))
	if err != nil {
		return err
	}
	if int64(len(raw)) > n {
		return invalid
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(v); err != nil {
		return invalid
	}
	if decoder.Decode(new(any)) != io.EOF {
		return invalid
	}
	return nil
}

func safeDir(path string) bool {
	info, err := os.Lstat(path)
	return err == nil && info.IsDir() && info.Sys().(*syscall.Stat_t).Uid == 0 && info.Mode().Perm()&0022 == 0
}

func load(profile string) (config, error) {
	var c config
	if !profileName.MatchString(profile) || !safeDir(configDir) {
		return c, invalid
	}
	f, err := os.OpenFile(filepath.Join(configDir, profile+".json"), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return c, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Sys().(*syscall.Stat_t).Uid != 0 || info.Mode().Perm()&0077 != 0 {
		return c, invalid
	}
	if err = readJSON(f, 16384, &c); err != nil {
		return c, err
	}
	_, err = c.protection()
	return c, err
}

func markers(dir string, wanted map[string]bool) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if !markerName.MatchString(e.Name()) {
			continue
		}
		if !e.Type().IsRegular() {
			return invalid
		}
		if wanted[e.Name()] {
			delete(wanted, e.Name())
			continue
		}
		if err := os.Remove(filepath.Join(dir, e.Name())); err != nil {
			return err
		}
	}
	for name := range wanted {
		f, err := os.OpenFile(filepath.Join(dir, name), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0644)
		if err != nil {
			return err
		}
		if err = f.Close(); err != nil {
			return err
		}
	}
	return nil
}

type worker struct {
	firewall     func(context.Context, string, policy, bool) error
	checked      time.Time
	issue        string
	activeSets   bool
	nginxApplied *string

	profile, dir, endpoint, token string
	cfg                           config
	client                        *http.Client
	applied                       *string
	last                          time.Time
}

func (w *worker) sync(ctx context.Context) error {
	receipt, nginx := w.applied, w.nginxApplied
	w.applied, w.nginxApplied = nil, nil
	if time.Since(w.last) >= 15*time.Second {
		receipt, nginx = nil, nil
	}
	issue := w.issue
	if w.cfg.Firewall && w.checked.IsZero() {
		issue = "checking"
	}
	body, err := json.Marshal(struct {
		Issue        string  `json:"firewallIssue,omitempty"`
		NginxApplied *string `json:"nginxApplied,omitempty"`
		Host         string  `json:"host"`
		Firewall     bool    `json:"firewall"`
		Applied      *string `json:"applied"`
	}{issue, nginx, w.cfg.Host, w.cfg.Firewall && issue == "", receipt})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, w.endpoint, bytes.NewReader(body))
	if err != nil {
		return invalid
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+w.token)
	res, err := w.client.Do(req)
	if err != nil {
		return errors.New("connection failed")
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return errors.New("synchronization refused")
	}
	var data policy
	if err = readJSON(res.Body, maxPolicy, &data); err != nil {
		return err
	}
	p, err := w.cfg.prepare(data, time.Now().Unix())
	if err != nil {
		return err
	}
	if err = markers(w.dir, p.markers); err != nil {
		return errors.New("Nginx marker update failed")
	}
	if !p.protected {
		w.last = time.Now()
		w.nginxApplied = &data.Revision
	}
	// Idle sites only need a periodic read-only check. Retry the last removal
	// after a failed acknowledgement, since an old lease might still be live.
	renew := len(p.sets[0])+len(p.sets[1]) > 0
	if w.cfg.Firewall && (renew || w.activeSets || time.Since(w.checked) >= time.Minute || w.issue != "") {
		checkOnly := !renew && !w.activeSets
		if renew {
			w.activeSets = true
		}
		err = w.firewall(ctx, w.profile, data, checkOnly)
		w.checked = time.Now()
		w.issue = ""
		if err != nil {
			switch err {
			case errBinary:
				w.issue = "binary"
			case errCheck:
				w.issue = "check"
			case errApply:
				w.issue = "apply"
			default:
				w.issue = "helper"
			}
			return errors.New("Nginx only: firewall " + w.issue)
		}
		w.activeSets = renew
	}
	if p.protected {
		return errors.New("protected address")
	}
	if !p.complete {
		return errors.New("Nginx only: firewall disabled")
	}
	w.applied = &data.Revision
	w.nginxApplied = nil
	return nil
}

func (w *worker) run(ctx context.Context, logger *log.Logger) {
	if err := os.Mkdir(w.dir, 0755); err != nil && !os.IsExist(err) || !safeDir(w.dir) {
		logger.Printf("[guard] %s: runtime directory unavailable", w.profile)
		return
	}
	var failed bool
	for ctx.Err() == nil {
		err := w.sync(ctx)
		if err != nil && !failed && ctx.Err() == nil {
			logger.Printf("[guard] %s: %v", w.profile, err)
		}
		if err == nil && failed {
			logger.Printf("[guard] %s: synchronized", w.profile)
		}
		failed = err != nil
		select {
		case <-ctx.Done():
			return
		case <-time.After(5 * time.Second):
		}
	}
}

// Only the local systemd drop-in can opt an entry point into policy pulls.
func Start(ctx context.Context, server, token, profiles string, logger *log.Logger, console *http.Client) {
	if profiles == "" {
		return
	}
	base, err := url.Parse(server)
	if err != nil || base.Scheme != "https" || base.Hostname() == "" || base.User != nil || base.RawQuery != "" || base.Fragment != "" ||
		!strings.HasPrefix(token, "ocula_agt_") || !safeDir(runtimeDir) {
		logger.Print("[guard] requires an HTTPS console, Agent credentials and runtime directory")
		return
	}
	client := &http.Client{Timeout: 4 * time.Second, Transport: &http.Transport{IdleConnTimeout: 20 * time.Second},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	if console != nil {
		client.Transport = console.Transport
	}
	seen := map[string]bool{}
	for _, entry := range strings.Split(profiles, ",") {
		name := strings.TrimSpace(entry)
		cfg, err := load(name)
		if err != nil || seen[cfg.Host] {
			logger.Print("[guard] invalid or duplicate site profile")
			continue
		}
		seen[cfg.Host] = true
		w := worker{firewall: applyFirewall, profile: name, cfg: cfg, dir: filepath.Join(runtimeDir, name), token: token, client: client,
			endpoint: strings.TrimRight(server, "/") + "/api/v1/ip-guard/sync"}
		go w.run(ctx, logger)
	}
}
