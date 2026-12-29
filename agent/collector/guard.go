package collector

import (
	"net/netip"
	"time"

	"ocula/agent/internal/guard"
)

func FirewallPlan(raw []byte, host string, protect []string, now time.Time) (string, []netip.Addr, time.Time, error) {
	return guard.FirewallPlan(raw, host, protect, now)
}
