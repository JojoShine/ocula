//go:build !setup

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"time"

	"github.com/tailscale/wf"
	"golang.org/x/sys/windows"
	"ocula/agent/collector"
)

type guardConfig struct {
	Host    string     `json:"host"`
	Local   netip.Addr `json:"local"`
	Port    uint16     `json:"port"`
	Protect []string   `json:"protect"`
}

func (c guardConfig) filters(ips []netip.Addr) (*wf.Session, error) {
	s, err := wf.New(&wf.Options{Name: "Ocula Windows Guard", Dynamic: true})
	if err != nil {
		return nil, err
	}
	id, err := windows.GenerateGUID()
	if err != nil {
		return nil, errors.Join(err, s.Close())
	}
	layer := wf.LayerALEAuthRecvAcceptV4
	if c.Local.Is6() {
		layer = wf.LayerALEAuthRecvAcceptV6
	}
	group := wf.SublayerID(id)
	if err = s.AddSublayer(&wf.Sublayer{ID: group, Name: "Ocula temporary ingress", Weight: 100}); err != nil {
		return nil, errors.Join(err, s.Close())
	}
	for _, ip := range ips {
		if ip.Is4() != c.Local.Is4() {
			return nil, errors.Join(errors.New("address family mismatch"), s.Close())
		}
		guid, err := windows.GenerateGUID()
		if err != nil {
			return nil, errors.Join(err, s.Close())
		}
		rule := &wf.Rule{ID: wf.RuleID(guid), Name: "Ocula temporary web block", Layer: layer, Sublayer: group, Action: wf.ActionBlock, Weight: 10, Conditions: []*wf.Match{
			{Field: wf.FieldIPProtocol, Op: wf.MatchTypeEqual, Value: uint8(6)},
			{Field: wf.FieldIPLocalAddress, Op: wf.MatchTypeEqual, Value: c.Local},
			{Field: wf.FieldIPLocalPort, Op: wf.MatchTypeEqual, Value: c.Port},
			{Field: wf.FieldIPRemoteAddress, Op: wf.MatchTypeEqual, Value: ip},
		}}
		if err = s.AddRule(rule); err != nil {
			return nil, errors.Join(err, s.Close())
		}
	}
	return s, nil
}
func (a *agent) guardPolicy(ctx context.Context, c guardConfig, applied string) (string, []netip.Addr, time.Time, error) {
	var receipt *string
	if applied != "" {
		receipt = &applied
	}
	body, err := json.Marshal(object{"host": c.Host, "firewall": true, "applied": receipt})
	if err != nil {
		return "", nil, time.Time{}, err
	}
	req, err := http.NewRequestWithContext(ctx, "POST", a.cfg.Server+"/api/v1/ip-guard/sync", bytes.NewReader(body))
	if err != nil {
		return "", nil, time.Time{}, err
	}
	req.Header.Set("Authorization", "Bearer "+a.cfg.Token)
	req.Header.Set("Content-Type", "application/json")
	res, err := a.client.Do(req)
	if err != nil {
		return "", nil, time.Time{}, err
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return "", nil, time.Time{}, errors.New("guard authorization unavailable")
	}
	data, err := io.ReadAll(io.LimitReader(res.Body, 131073))
	if err != nil || len(data) > 131072 {
		return "", nil, time.Time{}, errors.New("invalid guard response")
	}
	return collector.FirewallPlan(data, c.Host, c.Protect, time.Now())
}

// Run only as a separate administrator-authorized process. A dynamic WFP
// session removes its filters when the helper exits, even on a crash.
func (a *agent) guard(ctx context.Context, root string) error {
	if !windows.GetCurrentProcessToken().IsElevated() {
		return errors.New("guard needs a separate administrator session")
	}
	raw, err := os.ReadFile(filepath.Join(root, "guard.json"))
	if err != nil {
		return err
	}
	var c guardConfig
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(&c) != nil || dec.Decode(new(any)) != io.EOF || !validHost(c.Host) || len(c.Protect) == 0 || !c.Local.IsGlobalUnicast() || c.Local.Is4In6() || c.Local.Zone() != "" || (c.Port != 80 && c.Port != 443) {
		return errors.New("expected dedicated local web address, port 80/443 and protected management ranges")
	}
	addresses, err := net.InterfaceAddrs()
	if err != nil {
		return err
	}
	local := false
	for _, addr := range addresses {
		if p, e := netip.ParsePrefix(addr.String()); e == nil {
			ip := p.Addr().Unmap()
			c.Protect = append(c.Protect, ip.String())
			if ip == c.Local {
				local = true
			}
		}
	}
	if !local {
		return errors.New("guard address is not local")
	}
	session, err := c.filters(nil)
	if err != nil {
		return err
	}
	defer func() {
		if session != nil {
			if err := session.Close(); err != nil {
				log.Print(err)
			}
		}
	}()
	var revision string
	until := time.Now().Add(15 * time.Second)
	for ctx.Err() == nil {
		if time.Until(until) < time.Second {
			if err := session.Close(); err != nil {
				return err
			}
			session = nil
			revision = ""
		}
		timeout := 4 * time.Second
		if session != nil {
			timeout = min(timeout, time.Until(until))
		}
		poll, cancel := context.WithTimeout(ctx, timeout)
		next, ips, expiry, err := a.guardPolicy(poll, c, revision)
		cancel()
		if err != nil {
			return err
		}
		if next != revision {
			fresh, err := c.filters(ips)
			if err != nil {
				return err
			}
			if session != nil {
				if err = session.Close(); err != nil {
					return errors.Join(err, fresh.Close())
				}
			}
			session = fresh
			revision = next
		}
		until = expiry
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(min(4*time.Second, time.Until(until))):
		}
	}
	return nil
}
