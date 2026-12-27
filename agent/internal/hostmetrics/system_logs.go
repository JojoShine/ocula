//go:build unix

package hostmetrics

import (
	"bytes"
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"syscall"
	"time"
)

const logLimit = 256 << 10

type logCursor struct {
	name   string
	info   os.FileInfo
	offset int64
}

// Start at EOF, follow rotations of the selected file, and retain incomplete lines on disk.
func (c *logCursor) read(root string, names ...string) ([]byte, int) {
	for i, name := range names {
		f, err := os.OpenFile(filepath.Join(root, name), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		if err != nil {
			continue
		}
		defer f.Close()
		info, err := f.Stat()
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		if c.name != name {
			c.offset = info.Size()
		} else if !os.SameFile(c.info, info) || info.Size() < c.offset {
			c.offset = 0
		}
		c.name, c.info = name, info
		if info.Size()-c.offset > logLimit {
			c.offset = info.Size() - logLimit
		}
		data := make([]byte, info.Size()-c.offset)
		if _, err = f.ReadAt(data, c.offset); err != nil {
			return nil, 0
		}
		end := bytes.LastIndexByte(data, '\n') + 1
		c.offset += int64(end)
		return data[:end], i + 1
	}
	*c = logCursor{}
	return nil, 0
}

type logBucket struct {
	sources []SSHSource
	at      time.Time
	counts  map[string]int
}
type logSampler struct {
	buffer       LogBuffer
	auth, system logCursor
	since        int64
	buckets      []logBucket
}

// Match only the program field, not text quoted by an unrelated application.
const prefix = "(?m)^(?:[A-Z][a-z]{2} +[0-9]{1,2}(?: [0-9:]+)?|[0-9][^ \\n]*) [^ \\n]+ "

var authEvents = map[string]*regexp.Regexp{
	"sshFailures": regexp.MustCompile(prefix + "sshd(?:-session)?\\[[0-9]+\\]: Failed (?:password|publickey|keyboard-interactive(?:/pam)?) for "),
	"sudoDenied":  regexp.MustCompile(prefix + "sudo(?:\\[[0-9]+\\])?: +[^\\n;]+ : (?:user NOT in sudoers|command not allowed|user NOT authorized on host|[0-9]+ incorrect password attempts?)"),
}

const kernel = prefix + "kernel: (?:\\[ *[0-9.]+\\] )?"

var systemEvents = map[string]*regexp.Regexp{
	"oomKills":        regexp.MustCompile(kernel + "(?:Memory cgroup out of memory|Out of memory): Killed process [0-9]+ "),
	"diskErrors":      regexp.MustCompile(kernel + "(?:Buffer I/O error on dev |(?:blk_update_request: )?I/O error, dev |EXT4-fs error )"),
	"serviceFailures": regexp.MustCompile(prefix + "systemd\\[1\\]: [^ :\\n]+\\.service: Failed with result '"),
}

func countLog(data []byte, patterns map[string]*regexp.Regexp, out map[string]int) {
	for key, re := range patterns {
		out[key] = len(re.FindAllIndex(data, -1))
	}
}

// Use non-overlapping whole seconds only on systems without a syslog file.
func readJournal(start, end int64) ([]byte, bool) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/bin/journalctl", "--system", "--quiet", "--no-pager", "-o", "short-unix", "-n", "500",
		"--since=@"+strconv.FormatInt(start, 10), "--until=@"+strconv.FormatInt(end-1, 10)+".999999")
	cmd.Env = []string{"LANG=C", "PATH=/usr/bin:/bin"}
	pipe, err := cmd.StdoutPipe()
	if err != nil || cmd.Start() != nil {
		return nil, false
	}
	data, err := io.ReadAll(io.LimitReader(pipe, logLimit+1))
	if len(data) > logLimit {
		cancel()
	}
	return data, cmd.Wait() == nil && err == nil && len(data) <= logLimit
}

func (s *logSampler) sample(root string, now time.Time, out map[string]int) {
	counts := map[string]int{}
	auth, a := s.auth.read(root, "var/log/auth.log", "var/log/secure")
	data, source := s.system.read(root, "var/log/syslog", "var/log/messages")
	if source == 0 && root == "/" && s.since > 0 && s.since < now.Unix() {
		if lines, ok := readJournal(s.since, now.Unix()); ok {
			data, source = lines, 3
		}
	}
	s.since = now.Unix()
	record := func(data []byte, patterns map[string]*regexp.Regexp, name string) {
		countLog(data, patterns, counts)
		for key, re := range patterns {
			s.buffer.capture(now, key, data, re, name, nil, counts[key])
		}
	}
	name := "/" + s.system.name
	if source == 3 {
		name = "journald"
	}
	if a != 0 {
		record(auth, authEvents, "/"+s.auth.name)
	} else if source == 3 {
		auth = data
		record(data, authEvents, name)
	}
	if source != 0 {
		out["logSource"] = source
		record(data, systemEvents, name)
	}
	for len(s.buckets) > 0 && now.Sub(s.buckets[0].at) >= 5*time.Minute {
		s.buckets = s.buckets[1:]
	}
	s.buckets = append(s.buckets, logBucket{at: now, counts: counts, sources: parseSSH(auth)})
	// Missing sources must not resolve an active alert.
	for key := range counts {
		for _, b := range s.buckets {
			out[key] += b.counts[key]
		}
	}
}
