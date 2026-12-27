//go:build unix

package hostmetrics

import (
	"testing"
	"time"
)

func TestSSHWindow(t *testing.T) {
	data := []byte("Dec 27 01:00:01 srv sshd[2]: pam_unix(sshd:auth): authentication failure; rhost=192.0.2.1\n" +
		"Dec 27 01:00:02 srv sshd[2]: Failed password for root from 192.0.2.1 port 1 ssh2\n" +
		"Dec 27 01:00:02 srv sshd[3]: Failed password for invalid user guest from 2001:db8::1 port 1 ssh2\n" +
		"Dec 27 01:00:03 srv sshd[2]: Accepted password for root from 192.0.2.1 port 1 ssh2\n")
	now := time.Now()
	b := logBucket{at: now, sources: parseSSH(data)}
	rows := sshWindow([]logBucket{b, b})
	if len(rows) != 2 || rows[0].Count != 2 || rows[0].Account != "root" || !rows[0].Success || rows[1].Success {
		t.Fatal(rows)
	}
}
