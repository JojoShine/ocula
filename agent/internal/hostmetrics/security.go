//go:build unix

package hostmetrics

import (
	"crypto/sha256"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
)

var watched = map[string]string{
	"passwdChanged": "etc/passwd", "sudoersChanged": "etc/sudoers",
	"sshdChanged": "etc/ssh/sshd_config", "cronChanged": "etc/crontab",
	"rootKeysChanged": "root/.ssh/authorized_keys",
}

type securitySampler struct {
	root     string
	files    map[string]string
	until    map[string]time.Time
	logs     logSampler
	pid      int
	pidUntil time.Time
}

// The unified heartbeat calls this serially.
func NewSecurity(buffer LogBuffer) func() (map[string]int, []SSHSource) {
	if runtime.GOOS != "linux" {
		return nil
	}
	s := securitySampler{root: "/", logs: logSampler{buffer: buffer}}
	var next time.Time
	var last map[string]int
	var sources []SSHSource
	return func() (map[string]int, []SSHSource) {
		now := time.Now()
		if !now.Before(next) {
			last = s.sample(now)
			sources = nil
			if last["sshFailures"] >= 10 {
				sources = sshWindow(s.logs.buckets)
			}
			next = now.Add(30 * time.Second)
		}
		return last, sources
	}
}

func (s *securitySampler) sample(now time.Time) map[string]int {
	out := make(map[string]int)
	if s.files == nil {
		s.files = make(map[string]string)
		s.until = make(map[string]time.Time)
	}
	for key, path := range watched {
		current, ok := fingerprint(filepath.Join(s.root, path))
		if !ok {
			continue
		}
		if previous, seen := s.files[key]; seen && previous != current {
			s.until[key] = now.Add(10 * time.Minute)
		}
		s.files[key] = current
		out[key] = 0
		if now.Before(s.until[key]) {
			out[key] = 1
		}
	}
	s.logs.sample(s.root, now, out)
	pid, complete := temporaryProcess(filepath.Join(s.root, "proc"))
	if pid > 0 {
		s.pid = pid
		s.pidUntil = now.Add(5 * time.Minute)
	}
	if now.Before(s.pidUntil) {
		out["tempPid"] = s.pid
	} else if complete {
		out["tempPid"] = 0
	}
	return out
}

func fingerprint(path string) (string, bool) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return "", os.IsNotExist(err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > 1<<20 {
		return "", false
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, 1<<20+1))
	return info.Mode().String() + string(h.Sum(nil)), err == nil && n == info.Size()
}

func temporaryProcess(root string) (int, bool) {
	dir, err := os.Open(root)
	if err != nil {
		return 0, false
	}
	defer dir.Close()
	names, err := dir.Readdirnames(4096)
	if err != nil && err != io.EOF {
		return 0, false
	}
	complete := len(names) < 4096
	for _, name := range names {
		pid, err := strconv.Atoi(name)
		if err != nil || pid <= 0 {
			continue
		}
		target, err := os.Readlink(filepath.Join(root, name, "exe"))
		if err != nil {
			if !os.IsNotExist(err) {
				complete = false
			}
			continue
		}
		if strings.HasPrefix(target, "/tmp/") || strings.HasPrefix(target, "/var/tmp/") || strings.HasPrefix(target, "/dev/shm/") {
			return pid, true
		}
	}
	return 0, complete
}
