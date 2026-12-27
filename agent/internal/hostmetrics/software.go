package hostmetrics

import (
	"context"
	"path"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"time"
)

const DefaultSoftwareAuditInterval = 6 * time.Hour

// SoftwareComponent matches web/src/lib/host-advisories.ts softwareComponentSchema.
type SoftwareComponent struct {
	PatchedCVEs   []string `json:"patchedCves,omitempty"`
	VersionSource string   `json:"versionSource,omitempty"`
	Name          string   `json:"name"`
	Version       string   `json:"version"`
	Source        string   `json:"source"`
	Detail        string   `json:"detail,omitempty"`
	Running       bool     `json:"running,omitempty"`
	BuiltAt       string   `json:"builtAt,omitempty"`
}

// OSSecurityUpdate matches web/src/lib/host-advisories.ts osSecurityUpdateSchema.
type OSSecurityUpdate struct {
	AdvisoryID    string `json:"advisoryId"`
	Severity      string `json:"severity"`
	Pkg           string `json:"pkg"`
	TargetVersion string `json:"targetVersion,omitempty"`
	CVEID         string `json:"cveId,omitempty"`
}

// SoftwareAudit matches web/src/lib/host-advisories.ts hostSoftwareAuditSchema.
type SoftwareAudit struct {
	Architecture       string              `json:"architecture,omitempty"`
	AuditedAt          string              `json:"auditedAt"`
	Virtualization     string              `json:"virtualization"`
	BiosVendor         string              `json:"biosVendor,omitempty"`
	BiosVersion        string              `json:"biosVersion,omitempty"`
	BiosDate           string              `json:"biosDate,omitempty"`
	ProductName        string              `json:"productName,omitempty"`
	Microcode          string              `json:"microcode,omitempty"`
	KernelBuiltAt      string              `json:"kernelBuiltAt,omitempty"`
	OSUpdateSource     string              `json:"osUpdateSource,omitempty"`
	OSUpdates          []OSSecurityUpdate  `json:"osUpdates"`
	CPUVulnerabilities []string            `json:"cpuVulnerabilities"`
	Components         []SoftwareComponent `json:"components"`
}

// NewSoftwareAuditor returns a non-blocking cached collector suitable for the
// heartbeat loop. Collection runs asynchronously on first invocation and
// refreshes every interval (default 6h) without ever delaying heartbeats.
func NewSoftwareAuditor(interval time.Duration) func() *SoftwareAudit {
	if runtime.GOOS != "linux" {
		return nil
	}
	return newSoftwareAuditorWithCollector(interval, collectSoftwareAudit)
}

func newSoftwareAuditorWithCollector(interval time.Duration, collect func(context.Context) *SoftwareAudit) func() *SoftwareAudit {
	if interval <= 0 {
		interval = DefaultSoftwareAuditInterval
	}
	var (
		mu          sync.Mutex
		cached      *SoftwareAudit
		lastAttempt time.Time
		running     bool
	)
	trigger := func(now time.Time) {
		mu.Lock()
		if running || (!lastAttempt.IsZero() && now.Sub(lastAttempt) < interval) {
			mu.Unlock()
			return
		}
		running = true
		lastAttempt = now
		mu.Unlock()

		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			res := collect(ctx)
			mu.Lock()
			if res != nil {
				cached = res
			}
			running = false
			mu.Unlock()
		}()
	}

	// Start initial read-only inventory in the background so it is ready quickly.
	trigger(time.Now())

	return func() *SoftwareAudit {
		trigger(time.Now())
		mu.Lock()
		defer mu.Unlock()
		return cached
	}
}

var (
	reOpenSSH     = regexp.MustCompile(`(?i)OpenSSH_([0-9.]+p\d+|[0-9.]+)`)
	reOpenSSL     = regexp.MustCompile(`(?i)OpenSSL\s+([0-9.]+[a-z]?)`)
	reNginx       = regexp.MustCompile(`(?i)(?:nginx|openresty)/([0-9.]+)`)
	reNode        = regexp.MustCompile(`v?([0-9]+\.[0-9]+\.[0-9]+)`)
	reRedisV      = regexp.MustCompile(`(?i)v=([0-9.]+)`)
	reSemver3     = regexp.MustCompile(`([0-9]+\.[0-9]+\.[0-9]+)`)
	rePostgres    = regexp.MustCompile(`(\d+(?:\.\d+)+)`)
	reMySQL       = regexp.MustCompile(`(?i)Ver\s+([0-9.]+)`)
	reJava        = regexp.MustCompile(`"([^"]+)"`)
	reMinio       = regexp.MustCompile(`(?i)(RELEASE\.\d{4}-\d{2}-\d{2}[^\s]*)`)
	reDocker      = regexp.MustCompile(`(?i)version\s+([0-9.]+)`)
	reHAProxy     = regexp.MustCompile(`(?i)version\s+([0-9.]+)`)
	reTagVer      = regexp.MustCompile(`(\d+\.\d+(?:\.\d+)?)`)
	reNodeTag     = regexp.MustCompile(`^v?(\d+(?:\.\d+(?:\.\d+)?)?)`)
	reDatabaseTag = regexp.MustCompile(`^(\d+(?:\.\d+){0,2})(?:-|$)`)
	reSSProc      = regexp.MustCompile(`"([^"]+)"`)
	reSSPid       = regexp.MustCompile(`pid=(\d+)`)
	reRpmNevra    = regexp.MustCompile(`^([a-zA-Z0-9_+.-]+?)-(\d[^-]*-[^-]+)$`)
	reAptInst     = regexp.MustCompile(`^Inst\s+(\S+)\s+\[[^\]]+\]\s+\(([^\s)]+)`)
)

func parseBinVersion(kind, text string) (string, string, bool) {
	switch kind {
	case "opensshexec":
		if m := reOpenSSH.FindStringSubmatch(text); len(m) == 2 {
			return "openssh", m[1], true
		}
	case "openssl":
		if m := reOpenSSL.FindStringSubmatch(text); len(m) == 2 {
			return "openssl", m[1], true
		}
	case "nginx":
		if m := reNginx.FindStringSubmatch(text); len(m) == 2 {
			return "nginx", m[1], true
		}
	case "node":
		if m := reNode.FindStringSubmatch(text); len(m) == 2 {
			return "node", m[1], true
		}
	case "redis":
		if m := reRedisV.FindStringSubmatch(text); len(m) == 2 {
			return "redis", m[1], true
		}
		if m := reSemver3.FindStringSubmatch(text); len(m) == 2 {
			return "redis", m[1], true
		}
	case "postgres":
		if m := rePostgres.FindStringSubmatch(text); len(m) == 2 {
			return "postgres", m[1], true
		}
	case "mysql":
		if m := reMySQL.FindStringSubmatch(text); len(m) == 2 {
			return "mysql", m[1], true
		}
	case "java":
		if m := reJava.FindStringSubmatch(text); len(m) == 2 {
			return "java", m[1], true
		}
	case "minio":
		if m := reMinio.FindStringSubmatch(text); len(m) == 2 {
			return "minio", m[1], true
		}
	case "haproxy":
		if m := reHAProxy.FindStringSubmatch(text); len(m) == 2 {
			return "haproxy", m[1], true
		}
	case "docker":
		if m := reDocker.FindStringSubmatch(text); len(m) == 2 {
			return "docker", m[1], true
		}
	}
	return "", "", false
}

func extractVersionFromImage(image string) (string, string, bool) {
	clean := strings.SplitN(image, "@", 2)[0]
	base := path.Base(clean)
	parts := strings.SplitN(base, ":", 2)
	if len(parts) != 2 {
		return "", "", false
	}
	repo := strings.ToLower(parts[0])
	tag := parts[1]
	if tag == "" || tag == "latest" || tag == "stable" || tag == "alpine" {
		return "", "", false
	}
	switch {
	case repo == "nginx" || strings.HasSuffix(repo, "-nginx") || repo == "openresty":
		if m := reTagVer.FindStringSubmatch(tag); len(m) == 2 {
			return "nginx", m[1], true
		}
	case repo == "node" || repo == "nodejs":
		if m := reNodeTag.FindStringSubmatch(tag); len(m) == 2 {
			return "node", m[1], true
		}
	case repo == "redis":
		if m := reDatabaseTag.FindStringSubmatch(tag); len(m) == 2 {
			return "redis", m[1], true
		}
	case repo == "postgres" || repo == "postgresql" || strings.HasSuffix(repo, "-postgres"):
		if m := reDatabaseTag.FindStringSubmatch(tag); len(m) == 2 {
			return "postgres", m[1], true
		}
	case repo == "mysql" || repo == "mariadb":
		if m := reTagVer.FindStringSubmatch(tag); len(m) == 2 {
			return "mysql", m[1], true
		}
	case repo == "minio":
		if m := reMinio.FindStringSubmatch(tag); len(m) == 2 {
			return "minio", m[1], true
		}
	case repo == "openjdk" || repo == "eclipse-temurin" || repo == "amazoncorretto":
		if m := reNodeTag.FindStringSubmatch(tag); len(m) == 2 {
			return "java", m[1], true
		}
	case repo == "tomcat":
		if m := reTagVer.FindStringSubmatch(tag); len(m) == 2 {
			return "tomcat", m[1], true
		}
	case repo == "nacos" || repo == "nacos-server":
		if m := reTagVer.FindStringSubmatch(tag); len(m) == 2 {
			return "nacos", m[1], true
		}
	case repo == "haproxy":
		if m := reTagVer.FindStringSubmatch(tag); len(m) == 2 {
			return "haproxy", m[1], true
		}
	}
	return "", "", false
}

func parseSSListening(raw string) (procs map[string]bool, pids []string) {
	procs = map[string]bool{}
	seenPid := map[string]bool{}
	for _, m := range reSSProc.FindAllStringSubmatch(raw, -1) {
		if len(m) == 2 && m[1] != "" {
			procs[strings.ToLower(m[1])] = true
		}
	}
	for _, m := range reSSPid.FindAllStringSubmatch(raw, -1) {
		if len(m) == 2 && m[1] != "" && !seenPid[m[1]] {
			seenPid[m[1]] = true
			pids = append(pids, m[1])
		}
	}
	return procs, pids
}

func classifyExecutable(exe string) (kind string, args []string, ok bool) {
	base := strings.ToLower(path.Base(exe))
	switch base {
	case "nginx", "openresty":
		return "nginx", []string{"-v"}, true
	case "node", "nodejs":
		return "node", []string{"-v"}, true
	case "redis-server":
		return "redis", []string{"-v"}, true
	case "postgres", "postmaster":
		return "postgres", []string{"-V"}, true
	case "mysqld", "mariadbd":
		return "mysql", []string{"-V"}, true
	case "java":
		return "java", []string{"-version"}, true
	case "minio":
		return "minio", []string{"--version"}, true
	case "haproxy":
		return "haproxy", []string{"-v"}, true
	default:
		return "", nil, false
	}
}

func mapPackageName(pkg string) (string, bool) {
	switch strings.ToLower(pkg) {
	case "openssh-server":
		return "openssh", true
	case "openssl":
		return "openssl", true
	case "glibc", "libc6":
		return "glibc", true
	case "sudo":
		return "sudo", true
	case "curl":
		return "curl", true
	case "polkit", "policykit-1":
		return "polkit", true
	case "systemd":
		return "systemd", true
	case "nginx", "nginx-core", "nginx-full", "nginx-light", "nginx-extras":
		return "nginx", true
	case "nodejs":
		return "node", true
	case "redis", "redis-server":
		return "redis", true
	case "postgresql", "postgresql-server":
		return "postgres", true
	case "mysql-server", "mariadb-server":
		return "mysql", true
	case "docker-ce", "docker-engine", "docker.io":
		return "docker", true
	case "tomcat", "tomcat9", "tomcat10":
		return "tomcat", true
	case "haproxy":
		return "haproxy", true
	default:
		return "", false
	}
}

func mapUpdateSeverity(raw string) string {
	s := strings.ToLower(raw)
	switch {
	case strings.Contains(s, "crit"):
		return "critical"
	case strings.Contains(s, "imp"), strings.Contains(s, "high"):
		return "high"
	case strings.Contains(s, "mod"), strings.Contains(s, "med"):
		return "medium"
	default:
		return "low"
	}
}

func parseRpmSecurityLines(raw string) []OSSecurityUpdate {
	out := make([]OSSecurityUpdate, 0)
	seen := map[string]bool{}
	for _, line := range strings.Split(raw, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 || len(out) >= 80 {
			continue
		}
		id := fields[0]
		if !strings.HasPrefix(id, "CVE-") && !strings.HasPrefix(id, "KYLINSA-") &&
			!strings.HasPrefix(id, "RHSA-") && !strings.HasPrefix(id, "RLSA-") && !strings.HasPrefix(id, "ELSA-") {
			continue
		}
		pkg, target := fields[2], ""
		if m := reRpmNevra.FindStringSubmatch(fields[2]); len(m) == 3 {
			pkg, target = m[1], m[2]
		}
		key := id + ":" + pkg
		if seen[key] {
			continue
		}
		seen[key] = true
		u := OSSecurityUpdate{
			AdvisoryID:    trimMax(id, 64),
			Severity:      mapUpdateSeverity(fields[1]),
			Pkg:           trimMax(pkg, 128),
			TargetVersion: trimMax(target, 128),
		}
		if strings.HasPrefix(id, "CVE-") {
			u.CVEID = trimMax(id, 40)
		}
		out = append(out, u)
	}
	return out
}

func parseAptSecurityLines(raw string) []OSSecurityUpdate {
	out := make([]OSSecurityUpdate, 0)
	seen := map[string]bool{}
	for _, line := range strings.Split(raw, "\n") {
		if !strings.HasPrefix(line, "Inst ") || !strings.Contains(strings.ToLower(line), "security") {
			continue
		}
		if len(out) >= 80 {
			break
		}
		m := reAptInst.FindStringSubmatch(line)
		if len(m) != 3 {
			continue
		}
		id := "APT-SEC:" + m[1]
		if seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, OSSecurityUpdate{
			AdvisoryID:    trimMax(id, 64),
			Severity:      "high",
			Pkg:           trimMax(m[1], 128),
			TargetVersion: trimMax(m[2], 128),
		})
	}
	return out
}

func trimMax(s string, max int) string {
	s = strings.TrimSpace(s)
	if len(s) > max {
		return s[:max]
	}
	return s
}

func isListeningFor(procs map[string]bool, name string) bool {
	if procs[name] {
		return true
	}
	switch name {
	case "redis":
		return procs["redis-server"]
	case "postgres":
		return procs["postgres"] || procs["postmaster"]
	case "mysql":
		return procs["mysqld"] || procs["mariadbd"]
	case "nginx":
		return procs["nginx"] || procs["openresty"]
	case "node":
		return procs["node"] || procs["nodejs"]
	}
	return false
}
