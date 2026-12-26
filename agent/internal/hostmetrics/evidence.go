//go:build unix

package hostmetrics

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"
)

// A nil result means unavailable. An empty slice means no match in the bounded tail.
func ReadEvidence(metric string, nginx, docker, security bool) []Evidence {
	if !(nginx && nginxEvents[metric] != nil || docker && dockerEvents[metric] != nil ||
		security && (systemEvents[metric] != nil || authEvents[metric] != nil)) {
		return nil
	}
	return newServiceSampler(dockerEvents[metric] != nil).evidence(metric)
}

func contextLines(lines [][]byte, i int, source string, ports []int) Evidence {
	start := max(0, i-3)
	item := Evidence{Source: source, Ports: ports, Hit: i - start}
	for _, line := range lines[start:min(len(lines), i+5)] {
		text := string(line[:min(len(line), 3072)])
		if len(line) > 3072 {
			text = text + "…[行已截断]"
		}
		item.Lines = append(item.Lines, text)
	}
	return item
}

func (b LogBuffer) capture(now time.Time, key string, data []byte, re *regexp.Regexp, source string, ports []int, n int) {
	if b == nil || n == 0 {
		return
	}
	lines := bytes.Split(bytes.TrimSuffix(data, []byte("\n")), []byte("\n"))
	first, last := -1, -1
	for i, msg := range lines {
		if strings.HasSuffix(source, "/error.log") {
			msg, _, _ = bytes.Cut(msg, []byte(", client:"))
		}
		if re.Match(msg) {
			if first < 0 {
				first = i
			}
			last = i
		}
	}
	if first < 0 {
		return
	}
	rows := b[key]
	if len(rows) == 0 || rows[len(rows)-1].At != now.UnixMilli() {
		rows = append(rows, batch{HitCount: HitCount{At: now.UnixMilli()}, first: contextLines(lines, first, source, ports)})
	}
	row := &rows[len(rows)-1]
	row.Hits += n
	row.latest = contextLines(lines, last, source, ports)
	b[key] = rows
}

func matches(data []byte, re *regexp.Regexp, source string, ports []int) []Evidence {
	lines := bytes.Split(bytes.TrimSuffix(data, []byte("\n")), []byte("\n"))
	out := []Evidence{}
	for i := len(lines) - 1; i >= 0 && len(out) < 5; i-- {
		msg := lines[i]
		if strings.HasSuffix(source, "/error.log") {
			msg, _, _ = bytes.Cut(msg, []byte(", client:"))
		}
		if !re.Match(msg) {
			continue
		}
		item := contextLines(lines, i, source, ports)
		out = append(out, item)
	}
	return out
}

func (s *serviceSampler) evidence(metric string) []Evidence {
	if re := dockerEvents[metric]; re != nil {
		return s.containerEvidence(re)
	}
	var paths []string
	re := nginxEvents[metric]
	switch {
	case re != nil:
		paths = []string{"var/log/nginx/error.log", "usr/local/nginx/logs/error.log"}
	case authEvents[metric] != nil:
		re = authEvents[metric]
		paths = []string{"var/log/auth.log", "var/log/secure"}
	case systemEvents[metric] != nil:
		re = systemEvents[metric]
		paths = []string{"var/log/syslog", "var/log/messages"}
	default:
		return nil
	}
	for _, name := range paths {
		f, err := os.OpenFile(filepath.Join(s.root, name), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		if err != nil {
			continue
		}
		defer f.Close()
		info, err := f.Stat()
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		n := min(info.Size(), 512<<10)
		data := make([]byte, n)
		if _, err = f.ReadAt(data, info.Size()-n); err != nil {
			return nil
		}
		if info.Size() > n {
			_, data, _ = bytes.Cut(data, []byte("\n"))
		}
		return matches(data, re, "/"+name, nil)
	}
	if s.root == "/" && nginxEvents[metric] == nil {
		end := time.Now().Unix()
		if data, ok := readJournal(end-3600, end); ok {
			return matches(data, re, "journald", nil)
		}
	}
	return nil
}

// Docker TTY logs are plain text, other logs have an 8-byte stream header per frame.
func dockerText(data []byte) []byte {
	if len(data) == 0 || (data[0] != 1 && data[0] != 2) {
		return data
	}
	var text []byte
	for len(data) > 0 {
		if len(data) < 8 {
			return nil
		}
		n := int(binary.BigEndian.Uint32(data[4:8]))
		if n > len(data)-8 {
			return nil
		}
		text = append(text, data[8:8+n]...)
		data = data[8+n:]
	}
	return text
}

func (s *serviceSampler) containerEvidence(re *regexp.Regexp) []Evidence {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	var list []logContainer
	if json.Unmarshal(s.get(ctx, "json", 2<<20), &list) != nil || list == nil {
		return nil
	}
	out := []Evidence{}
	read := 0
	for _, c := range list[:min(len(list), 64)] {
		if len(c.Names) == 0 || !containerID.MatchString(c.ID) {
			continue
		}
		name := strings.TrimPrefix(c.Names[0], "/")
		if !containerName.MatchString(name) {
			continue
		}
		data := s.get(ctx, c.ID+"/logs?stdout=1&stderr=1&timestamps=1&tail=200", 256<<10)
		if data == nil {
			continue
		}
		read++
		ports := c.ports()
		hits := matches(dockerText(data), re, name, ports)
		out = append(out, hits[:min(5-len(out), len(hits))]...)
		if len(out) == 5 {
			break
		}
	}
	if len(list) > 0 && read == 0 {
		return nil
	}
	return out
}
