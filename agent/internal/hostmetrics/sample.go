// Package hostmetrics reads aggregate Linux counters only when explicitly enabled.
package hostmetrics

import (
	"io/fs"
	"math"
	"net"
	"os"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"
)

type Config struct {
	Interface string `json:"interface"`
	Disk      string `json:"disk"`
}

type ServiceLogs struct {
	Nginx      map[string]int `json:"nginx,omitempty"`
	Docker     map[string]int `json:"docker,omitempty"`
	Containers []string       `json:"containers,omitempty"`
	Read       int            `json:"read"`
	Total      int            `json:"total"`
}

type Executable struct {
	Name    string   `json:"name"`
	SHA     string   `json:"sha256"`
	Matches []string `json:"matches,omitempty"`
}

type IntelSnapshot struct {
	pendingLarge bool
	At           int64        `json:"at"`
	Scanned      int          `json:"scanned"`
	Skipped      int          `json:"skipped"`
	Errors       int          `json:"errors"`
	Yara         bool         `json:"yara"`
	Files        []Executable `json:"files"`
}

type LandingSnapshot struct {
	IntelSnapshot
	Watched int `json:"watched"`
}

type Snapshot struct {
	Landing     *LandingSnapshot   `json:"landing,omitempty"`
	Intel       *IntelSnapshot     `json:"intel,omitempty"`
	Evidence    map[string]Capture `json:"-"`
	ServiceLogs *ServiceLogs       `json:"serviceLogs,omitempty"`
	SSHSources  []SSHSource        `json:"sshSources,omitempty"`
	Security    map[string]int     `json:"security,omitempty"`
	Config
	OSID        string             `json:"osId,omitempty"`
	OSName      string             `json:"osName,omitempty"`
	OSVersion   string             `json:"osVersion,omitempty"`
	Kernel      string             `json:"kernel,omitempty"`
	Values      map[string]float64 `json:"values"`
	Mounts      []Mount            `json:"mounts,omitempty"`
	InterfaceIP string             `json:"interfaceIp,omitempty"`
	BlockLayout string             `json:"blockLayout,omitempty"`
}

type Mount struct {
	Path      string `json:"path"`
	Total     uint64 `json:"total"`
	Used      uint64 `json:"used"`
	Available uint64 `json:"available"`
}

type sampler struct {
	fs       fs.FS
	config   Config
	last     time.Time
	previous map[string]float64
}

var deviceName = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,62}$`)

// New returns a collector for the serial heartbeat loop. No background worker is needed.
func New(config *Config) func() *Snapshot {
	if config == nil || runtime.GOOS != "linux" {
		return nil
	}
	c := *config
	if !deviceName.MatchString(c.Interface) {
		c.Interface = ""
	}
	if !deviceName.MatchString(c.Disk) {
		c.Disk = ""
	}
	s := sampler{fs: os.DirFS("/"), config: c}
	return func() *Snapshot {
		result := s.sample(time.Now())
		if c.Interface != "" {
			if device, err := net.InterfaceByName(c.Interface); err == nil {
				if addresses, err := device.Addrs(); err == nil {
					result.InterfaceIP = interfaceIP(addresses)
				}
			}
		}
		filesystemUsage(result)
		return result
	}
}

// Report only the monitored interface, preferring IPv4 on dual-stack hosts.
func interfaceIP(addresses []net.Addr) string {
	var fallback string
	for _, addr := range addresses {
		network, ok := addr.(*net.IPNet)
		if !ok || !network.IP.IsGlobalUnicast() {
			continue
		}
		if network.IP.To4() != nil {
			return network.IP.String()
		}
		if fallback == "" {
			fallback = network.IP.String()
		}
	}
	return fallback
}

func (s *sampler) sample(now time.Time) *Snapshot {
	values := map[string]float64{}
	counters := map[string]float64{}
	read := func(path string) string {
		b, _ := fs.ReadFile(s.fs, path)
		return string(b)
	}
	parse := func(dst map[string]float64, key, raw string, scale float64) {
		n, err := strconv.ParseFloat(raw, 64)
		if err == nil && n >= 0 && !math.IsInf(n*scale, 0) {
			dst[key] = n * scale
		}
	}
	for _, line := range strings.Split(read("proc/stat"), "\n") {
		if !strings.HasPrefix(line, "cpu") {
			break
		}
		f := strings.Fields(line)
		if f[0] != "cpu" {
			values["cores"]++
			continue
		}
		// Guest time is already included in user/nice. Exclude idle and I/O wait from busy.
		if len(f) < 9 {
			continue
		}
		var busy, idle uint64
		for i, field := range f[1:9] {
			n, err := strconv.ParseUint(field, 10, 64)
			if err != nil {
				break
			}
			if i == 3 || i == 4 {
				idle += n
			} else {
				busy += n
			}
			if i == 7 {
				counters["busy"] = float64(busy)
				counters["idle"] = float64(idle)
			}
		}
	}
	for _, line := range strings.Split(read("proc/meminfo"), "\n") {
		f := strings.Fields(line)
		if len(f) != 3 || f[2] != "kB" {
			continue
		}
		switch f[0] {
		case "MemTotal:":
			parse(values, "memTotal", f[1], 1024)
		case "MemAvailable:":
			parse(values, "memAvailable", f[1], 1024)
		}
	}
	if f := strings.Fields(read("proc/loadavg")); len(f) >= 3 {
		for i, key := range []string{"load1", "load5", "load15"} {
			parse(values, key, f[i], 1)
		}
	}
	var header []string
	for _, line := range strings.Split(read("proc/net/snmp"), "\n") {
		if !strings.HasPrefix(line, "Tcp:") {
			continue
		}
		if header == nil {
			header = strings.Fields(line)
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != len(header) {
			break
		}
		for i, key := range header {
			switch key {
			case "CurrEstab":
				parse(values, "tcp", fields[i], 1)
			case "RetransSegs":
				parse(counters, "retransPerSec", fields[i], 1)
			}
		}
		break
	}
	if dev := s.config.Disk; dev != "" {
		if f := strings.Fields(read("sys/block/" + dev + "/stat")); len(f) >= 7 {
			parse(counters, "readBps", f[2], 512)
			parse(counters, "writeBps", f[6], 512)
		}
	}
	if dev := s.config.Interface; dev != "" {
		for _, dir := range []string{"rx", "tx"} {
			parse(counters, dir+"Bps", strings.TrimSpace(read("sys/class/net/"+dev+"/statistics/"+dir+"_bytes")), 1)
		}
	}
	seconds := now.Sub(s.last).Seconds()
	if seconds >= 1 && seconds <= 150 {
		values["intervalSec"] = seconds
		delta := func(k string) (float64, bool) {
			a, ok := s.previous[k]
			b, present := counters[k]
			return b - a, ok && present && b >= a
		}
		busy, bok := delta("busy")
		idle, iok := delta("idle")
		if bok && iok && busy+idle > 0 {
			values["cpuPct"] = 100 * busy / (busy + idle)
		}
		for _, k := range []string{"readBps", "writeBps", "rxBps", "txBps", "retransPerSec"} {
			if d, ok := delta(k); ok {
				values[k] = d / seconds
			}
		}
	}
	s.last, s.previous = now, counters
	result := &Snapshot{Config: s.config, Values: values}
	release := read("etc/os-release")
	if release == "" {
		release = read("usr/lib/os-release")
	}
	// Treat release metadata as data only. Do not source the file or report unrelated fields.
	var name string
	for _, line := range strings.Split(release, "\n") {
		key, value, ok := strings.Cut(line, "=")
		if !ok || len(value) > 194 {
			continue
		}
		value = strings.Trim(strings.TrimSpace(value), "\"'")
		switch key {
		case "ID":
			result.OSID = value
		case "PRETTY_NAME":
			result.OSName = value
		case "NAME":
			name = value
		case "VERSION_ID":
			result.OSVersion = value
		}
	}
	if result.OSName == "" {
		result.OSName = name
	}
	if kernel := strings.TrimSpace(read("proc/sys/kernel/osrelease")); len(kernel) <= 128 {
		result.Kernel = kernel
	}
	return result
}

type SSHSource struct {
	IP      string `json:"ip"`
	Account string `json:"account"`
	Count   int    `json:"count"`
	Success bool   `json:"success"`
}
