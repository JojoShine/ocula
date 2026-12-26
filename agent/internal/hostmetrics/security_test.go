//go:build unix

package hostmetrics

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSecuritySnapshot(t *testing.T) {
	root := t.TempDir()
	write := func(name, text string) {
		f := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(f), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(f, []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
	}
	const failure = "Dec 12 host sshd[123]: Failed password for invalid user secret from 192.0.2.9 port 1234 ssh2\n"
	write("var/log/secure", failure)
	write("etc/passwd", "initial")
	write("proc/12/status", "")
	if err := os.Symlink("/tmp/private-name", root+"/proc/12/exe"); err != nil {
		t.Fatal(err)
	}
	s := securitySampler{root: root}
	start := time.Unix(123456789, 0)
	first := s.sample(start)
	if first["sshFailures"] != 0 || first["tempPid"] != 12 || first["passwdChanged"] != 0 {
		t.Fatal(first)
	}
	write("etc/passwd", "changed")
	write("var/log/secure", strings.Repeat(failure, 11)+"sshd[2]: Accepted password for secret\n")
	next := s.sample(start.Add(time.Minute))
	if next["sshFailures"] != 10 || next["passwdChanged"] != 1 {
		t.Fatal(next)
	}
	raw, _ := json.Marshal(next)
	for _, secret := range []string{"secret", "private-name", "192.0.2.9", "changed"} {
		if strings.Contains(string(raw), secret) {
			t.Fatal("unexpected private data")
		}
	}
	if err := os.Rename(root+"/var/log/secure", root+"/var/log/secure.old"); err != nil {
		t.Fatal(err)
	}
	write("var/log/secure", failure)
	if n := s.sample(start.Add(2 * time.Minute))["sshFailures"]; n != 11 {
		t.Fatal(n)
	}
	if err := os.Remove(root + "/proc/12/exe"); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(root + "/etc/passwd"); err != nil {
		t.Fatal(err)
	}
	if s.sample(start.Add(12 * time.Minute))["passwdChanged"] != 1 {
		t.Fatal("file deletion missed")
	}
	final := s.sample(start.Add(23 * time.Minute))
	if final["sshFailures"] != 0 || final["passwdChanged"] != 0 || final["tempPid"] != 0 {
		t.Fatal(final)
	}
}

func TestSecurityUnknownIsNotClean(t *testing.T) {
	s := securitySampler{root: t.TempDir()}
	if err := os.MkdirAll(s.root+"/etc", 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/dev/null", s.root+"/etc/passwd"); err != nil {
		t.Fatal(err)
	}
	data := s.sample(time.Now())
	for _, key := range []string{"sshFailures", "tempPid", "passwdChanged"} {
		if _, ok := data[key]; ok {
			t.Fatalf("%s appeared healthy", key)
		}
	}
}

func TestSystemLogWindow(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "var/log")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	appendLog := func(name, lines string) {
		f, err := os.OpenFile(filepath.Join(dir, name), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		if _, err = f.WriteString(lines); err != nil {
			t.Fatal(err)
		}
	}
	const oom = "Dec 26 20:20:31 node kernel: [  11.25] Out of memory: Killed process 20 (private)\n"
	const service = "2026-12-26T20:21:10+08:00 node systemd[1]: private.service: Failed with result 'exit-code'.\n"
	const disk = "Dec 26 20:22:03 node kernel: I/O error, dev sda, sector 8\n"
	const sudo = "Dec 26 20:22:03 node sudo: private : user NOT in sudoers ; TTY=pts/1\n"
	appendLog("syslog", oom)
	appendLog("messages", disk)
	appendLog("auth.log", sudo)
	s := securitySampler{root: root, logs: logSampler{buffer: LogBuffer{}}}
	now := time.Unix(1800000000, 0)
	if m := s.sample(now); m["logSource"] != 1 || m["oomKills"] != 0 {
		t.Fatal(m)
	}
	appendLog("messages", disk)
	appendLog("syslog", oom+service+"Dec 26 20:22:03 node app: kernel: I/O error, dev sda\n"+sudo+disk[:32])
	appendLog("auth.log", sudo)
	m := s.sample(now.Add(time.Minute))
	if m["oomKills"] != 1 || m["serviceFailures"] != 1 || m["diskErrors"] != 0 || m["sudoDenied"] != 1 {
		t.Fatal(m)
	}
	evidence := s.logs.buffer.Snapshot(now.Add(time.Minute))
	if evidence["oomKills"].First.Source != "/var/log/syslog" || evidence["sudoDenied"].First.Source != "/var/log/auth.log" || evidence["serviceFailures"].First.Hit != 1 {
		t.Fatal("system log evidence mismatch")
	}
	appendLog("syslog", disk[32:])
	if err := os.Rename(dir+"/auth.log", dir+"/auth.old"); err != nil {
		t.Fatal(err)
	}
	appendLog("auth.log", sudo)
	m = s.sample(now.Add(2 * time.Minute))
	if m["oomKills"] != 1 || m["diskErrors"] != 1 || m["sudoDenied"] != 2 {
		t.Fatal(m)
	}
	m = s.sample(now.Add(7 * time.Minute))
	if m["oomKills"]+m["serviceFailures"]+m["diskErrors"]+m["sudoDenied"] != 0 {
		t.Fatal(m)
	}
	if err := os.Remove(dir + "/syslog"); err != nil {
		t.Fatal(err)
	}
	if m = s.sample(now.Add(8 * time.Minute)); m["logSource"] != 2 || m["diskErrors"] != 0 {
		t.Fatal(m)
	}
}

func TestJournalShortUnix(t *testing.T) {
	data := []byte("1790000000.123456 node kernel: Memory cgroup out of memory: Killed process 17 (fixture)\n" +
		"1790000000.456789 node sshd-session[17]: Failed publickey for fixture\n" +
		"1790000000.897654 node sudo[100]: test : 3 incorrect password attempts ; TTY=pts/1\n" +
		"1790000001.123456 node app[1]: systemd[1]: example.service: Failed with result 'timeout'.\n")
	out := map[string]int{}
	countLog(data, authEvents, out)
	countLog(data, systemEvents, out)
	if out["oomKills"] != 1 || out["sshFailures"] != 1 || out["sudoDenied"] != 1 || out["serviceFailures"] != 0 {
		t.Fatal(out)
	}
}

func TestLogFileLimit(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "var/log"), 0700); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "var/log/messages")
	if err := os.WriteFile(file, nil, 0600); err != nil {
		t.Fatal(err)
	}
	var cursor logCursor
	cursor.read(dir, "var/log/messages")
	if err := os.WriteFile(file, []byte(strings.Repeat("x", logLimit)+"\nnext"), 0600); err != nil {
		t.Fatal(err)
	}
	data, source := cursor.read(dir, "var/log/messages")
	if source != 1 || len(data) != logLimit-4 || data[len(data)-1] != '\n' {
		t.Fatal(source, len(data))
	}
}
