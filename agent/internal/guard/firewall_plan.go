package guard

import (
	"encoding/json"
	"net/netip"
	"time"
)

// FirewallPlan validates the same protected ranges and lease as the Linux guard.
// A firewall-only client cannot acknowledge an Nginx-only rule.
func FirewallPlan(raw []byte, host string, protect []string, now time.Time) (string, []netip.Addr, time.Time, error) {
	var data policy
	if err := json.Unmarshal(raw, &data); err != nil {
		return "", nil, time.Time{}, err
	}
	p, err := (config{Host: host, Protect: protect, Firewall: true}).prepare(data, now.Unix())
	if err != nil || !p.complete {
		return "", nil, time.Time{}, invalid
	}
	until := now.Add(15 * time.Second)
	var ips []netip.Addr
	for _, b := range data.Blocks {
		ip, err := netip.ParseAddr(b.IP)
		if err != nil || b.Mode != "both" || b.Until <= now.Unix() {
			return "", nil, time.Time{}, invalid
		}
		ips = append(ips, ip)
		if t := time.Unix(b.Until, 0); t.Before(until) {
			until = t
		}
	}
	return data.Revision, ips, until, nil
}
