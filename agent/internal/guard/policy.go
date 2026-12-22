// Package guard limits each decision to a locally provisioned Nginx site.
package guard

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

type config struct {
	Host     string   `json:"host"`
	Protect  []string `json:"protect"`
	Firewall bool     `json:"firewall"`
}
type block struct {
	IP    string `json:"ip"`
	Mode  string `json:"mode"`
	Until int64  `json:"until"`
}
type policy struct {
	Host     string  `json:"host"`
	Revision string  `json:"revision"`
	Blocks   []block `json:"blocks"`
}
type plan struct {
	markers   map[string]bool
	sets      [2][]string
	complete  bool
	protected bool
}

var (
	profileName = regexp.MustCompile("^[a-z][a-z0-9_]{0,23}$")
	revision    = regexp.MustCompile("^[0-9a-f]{64}$")
	markerName  = regexp.MustCompile("^[a-f0-9:.]+[.][0-9]+$")
	invalid     = errors.New("invalid guard configuration or policy")
)

func (c config) protection() ([]netip.Prefix, error) {
	if len(c.Protect) == 0 || c.Host == "" || len(c.Host) > 253 {
		return nil, invalid
	}
	ranges := make([]netip.Prefix, 0, len(c.Protect))
	for _, entry := range c.Protect {
		prefix, err := netip.ParsePrefix(entry)
		if err != nil {
			addr, e := netip.ParseAddr(entry)
			if e != nil || addr.Zone() != "" {
				return nil, invalid
			}
			prefix = netip.PrefixFrom(addr, addr.BitLen())
		}
		if prefix.Addr().Is4In6() || prefix != prefix.Masked() {
			return nil, invalid
		}
		ranges = append(ranges, prefix)
	}
	return ranges, nil
}

var reserved = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("2001:db8::/32"),
}

func allowed(ip netip.Addr, protected []netip.Prefix) bool {
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.Is4In6() || ip.Is6() && ip.As16()[0]>>5 != 1 {
		return false
	}
	for _, list := range [][]netip.Prefix{reserved, protected} {
		for _, prefix := range list {
			if prefix.Contains(ip) {
				return false
			}
		}
	}
	return true
}

func (c config) prepare(data policy, now int64) (plan, error) {
	protected, err := c.protection()
	if err != nil || data.Host != c.Host || !revision.MatchString(data.Revision) || data.Blocks == nil || len(data.Blocks) > 500 {
		return plan{}, invalid
	}
	p := plan{markers: map[string]bool{}, complete: true}
	for _, b := range data.Blocks {
		ip, err := netip.ParseAddr(b.IP)
		if err != nil || ip.Zone() != "" || ip.String() != b.IP || (b.Mode != "nginx" && b.Mode != "both") || b.Until <= 0 || b.Until > now+86460 {
			return plan{}, invalid
		}
		if b.Until <= now {
			continue
		}
		if !allowed(ip, protected) || b.IP == c.Host {
			p.complete = false
			p.protected = true
			continue
		}
		// Match the Nginx $msec map. No marker can outlive the next three slots.
		for s := now / 10; s < min(now/10+3, (b.Until+9)/10); s++ {
			p.markers[b.IP+"."+strconv.FormatInt(s, 10)] = true
		}
		if b.Mode == "both" {
			if !c.Firewall {
				p.complete = false
				continue
			}
			i := 0
			if ip.Is6() {
				i = 1
			}
			p.sets[i] = append(p.sets[i], fmt.Sprintf("%s timeout %ds", b.IP, min(int64(30), b.Until-now)))
		}
	}
	return p, nil
}

func (p plan) batch(profile string) (string, error) {
	if !profileName.MatchString(profile) {
		return "", invalid
	}
	var out strings.Builder
	for i, entries := range p.sets {
		target := "inet ocula_" + profile + " deny" + []string{"4", "6"}[i]
		fmt.Fprintln(&out, "flush set", target)
		if len(entries) > 0 {
			fmt.Fprintf(&out, "add element %s { %s }\n", target, strings.Join(entries, ", "))
		}
	}
	return out.String(), nil
}
