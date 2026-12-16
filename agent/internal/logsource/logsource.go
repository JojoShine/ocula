package logsource

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode"

	"ocula/agent/internal/protocol"
)

const (
	sampleBytes = 64 * 1024
	sampleLines = 20
)

var (
	commonConfigs = []string{
		"/usr/local/openresty/nginx/conf/nginx.conf", "/etc/openresty/nginx.conf", "/etc/nginx/nginx.conf", "/usr/local/nginx/conf/nginx.conf",
		"/opt/homebrew/etc/nginx/nginx.conf", "/usr/local/etc/nginx/nginx.conf",
	}
	commonLogs = []string{
		"/var/log/nginx/access.log", "/usr/local/nginx/logs/access.log",
		"/opt/homebrew/var/log/nginx/access.log", "/usr/local/var/log/nginx/access.log",
		"/var/log/apache2/access.log", "/var/log/httpd/access_log", "/private/var/log/apache2/access_log",
	}
	httpMethod = regexp.MustCompile(`^[A-Z]{2,16}$`)
)

// Inspect reads a bounded local sample and returns no log lines or request fields.
func Inspect(probe protocol.LogSourceProbe) *protocol.LogSourceResult {
	if probe.ID == "" {
		return nil
	}
	result := &protocol.LogSourceResult{ID: probe.ID, Action: probe.Action}
	switch probe.Action {
	case "discover":
		inventory := smartDiscover("/proc", commonConfigs, commonLogs)
		result.Services, result.Candidates = inventory.Services, inventory.Candidates
	case "verify":
		verification := verifySource(probe.Path, probe.Source)
		result.Verification = &verification
	default:
		return nil
	}
	return result
}

func validPath(path string) bool {
	return len(path) <= 4096 && filepath.IsAbs(path) && strings.IndexFunc(path, unicode.IsControl) < 0
}

func verify(path string) protocol.LogSourceVerification {
	return verifySource(path, nil)
}

func verifySource(path string, settings *protocol.LogCollection) protocol.LogSourceVerification {
	return inspectSample(path, settings, nil)
}

func inspectSample(path string, settings *protocol.LogCollection, candidate *protocol.LogSourceCandidate) protocol.LogSourceVerification {
	result := protocol.LogSourceVerification{Status: "invalid_path"}
	if !validPath(path) {
		return result
	}
	info, err := os.Stat(path)
	if err != nil {
		result.Status = fileError(err)
		return result
	}
	if !info.Mode().IsRegular() {
		result.Status = "not_regular"
		return result
	}

	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		result.Status = fileError(err)
		return result
	}
	defer file.Close()
	info, err = file.Stat()
	if err != nil {
		result.Status = "unreadable"
		return result
	}
	if !info.Mode().IsRegular() {
		result.Status = "not_regular"
		return result
	}

	result.ModifiedAt = info.ModTime().UTC().Format(time.RFC3339)
	offset := max(0, info.Size()-sampleBytes)
	sample, err := io.ReadAll(io.NewSectionReader(file, offset, sampleBytes))
	if err != nil {
		result.Status = "unreadable"
		return result
	}
	if len(sample) == 0 {
		result.Status = "empty"
		return result
	}
	if offset > 0 {
		var previous [1]byte
		if _, err := file.ReadAt(previous[:], offset-1); err != nil || previous[0] != '\n' {
			if cut := bytes.IndexByte(sample, '\n'); cut >= 0 {
				sample = sample[cut+1:]
			} else {
				sample = nil
			}
		}
	}

	source := protocol.LogCollection{}
	if settings != nil {
		source = *settings
	}
	if source.NginxFormat == "" && candidate == nil {
		source.NginxFormat = configuredLogFormat(path)
	}
	parser, err := newAccessParser(source)
	if err != nil {
		result.Status = "unsupported"
		return result
	}

	mixed := false
	lines := bytes.Split(sample, []byte{'\n'})
	for i := len(lines) - 1; i >= 0 && result.SampledLines < sampleLines; i-- {
		line := strings.TrimSpace(string(lines[i]))
		if line == "" {
			continue
		}
		result.SampledLines++
		if event, format := parser.parse(line); format != "" {
			if candidate != nil {
				if result.MatchedLines == 0 {
					candidate.Host = event.Host
				} else if candidate.Host != event.Host {
					candidate.Host = ""
				}
			}
			result.MatchedLines++
			mixed = mixed || (result.Format != "" && result.Format != format)
			result.Format = format
		}
	}
	switch {
	case result.MatchedLines == 0:
		result.Status = "unsupported"
	case mixed || result.MatchedLines != result.SampledLines:
		result.Status, result.Format = "mixed", ""
	default:
		result.Status = "verified"
	}
	return result
}

func fileError(err error) string {
	if os.IsNotExist(err) {
		return "missing"
	}
	return "unreadable"
}

func validStatus(value string) bool {
	status, err := strconv.Atoi(value)
	return err == nil && len(value) == 3 && status >= 100 && status <= 599
}
