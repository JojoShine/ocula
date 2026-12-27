//go:build unix

package hostmetrics

import (
	"net/netip"
	"regexp"
	"sort"
)

var loginLine = regexp.MustCompile(prefix + `sshd(?:-session)?\[[0-9]+\]: (Failed|Accepted) (?:password|publickey|keyboard-interactive(?:/pam)?) for (?:invalid user )?([a-zA-Z0-9_.@-]{1,64}) from ([a-fA-F0-9:.]+) port [0-9]+`)

// PAM and disconnect messages describe the same attempt. Count only sshd outcomes.
func parseSSH(data []byte) []SSHSource {
	var events []SSHSource
	for _, m := range loginLine.FindAllSubmatch(data, -1) {
		ip, err := netip.ParseAddr(string(m[3]))
		if err != nil {
			continue
		}
		events = append(events, SSHSource{IP: ip.Unmap().String(), Account: string(m[2]), Success: string(m[1]) == "Accepted"})
	}
	return events
}
func sshWindow(buckets []logBucket) []SSHSource {
	type pair struct{ ip, account string }
	counts := map[pair]SSHSource{}
	for _, b := range buckets {
		for _, e := range b.sources {
			k := pair{e.IP, e.Account}
			v := counts[k]
			if e.Success {
				if v.Count == 0 {
					continue
				}
				v.Success = true
			} else {
				v.IP = e.IP
				v.Account = e.Account
				v.Count++
			}
			counts[k] = v
		}
	}
	var rows []SSHSource
	for _, v := range counts {
		rows = append(rows, v)
	}
	sort.Slice(rows, func(i, j int) bool {
		a, b := rows[i], rows[j]
		if a.Success != b.Success {
			return a.Success
		}
		if a.Count != b.Count {
			return a.Count > b.Count
		}
		if a.IP != b.IP {
			return a.IP < b.IP
		}
		return a.Account < b.Account
	})
	if len(rows) > 20 {
		return rows[:20]
	}
	return rows
}
