package logsource

import (
	"math"
	"net"
	"strconv"
	"strings"

	"ocula/agent/internal/protocol"
)

func elapsedMS(value string) *int64 {
	s, e := strconv.ParseFloat(strings.TrimSpace(value), 64)
	if e != nil || s < 0 || s > 86400 || math.IsNaN(s) {
		return nil
	}
	ms := int64(math.Round(s * 1000))
	return &ms
}

func nginxPath(id, parent, addrs, statuses, times, total string) *protocol.RequestPath {
	path := protocol.NewRequestPath(id, parent)
	path.DurationMS = elapsedMS(total)
	// Nginx separates retry groups with a spaced colon. Never split an IPv6 literal.
	split := func(s string) []string { return strings.Split(strings.ReplaceAll(s, " : ", ","), ",") }
	if addrs != "" && addrs != "-" && len(addrs) <= 2048 {
		hosts, codes, durations := split(addrs), split(statuses), split(times)
		for i, addr := range hosts {
			if i >= 8 {
				path.Partial = true
				break
			}
			ip, port, err := net.SplitHostPort(strings.TrimSpace(addr))
			n, e := strconv.ParseUint(port, 10, 16)
			host := net.ParseIP(ip)
			if err != nil || host == nil || e != nil || n == 0 {
				path.Partial = true
				continue
			}
			hop := protocol.PathTarget{IP: host.String(), Port: uint16(n)}
			if len(codes) == len(hosts) {
				if code, e := strconv.Atoi(strings.TrimSpace(codes[i])); e == nil && code >= 100 && code <= 599 {
					hop.Status = code
				}
			}
			if len(durations) == len(hosts) {
				hop.DurationMS = elapsedMS(durations[i])
			}
			path.Attempts = append(path.Attempts, hop)
		}
	}
	if path.RequestKey == "" && path.TraceKey == "" && path.DurationMS == nil && len(path.Attempts) == 0 {
		return nil
	}
	return &path
}
