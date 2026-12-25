//go:build linux

package hostmetrics

import (
	"bufio"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

func runCmd(ctx context.Context, timeout time.Duration, name string, args ...string) string {
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(cctx, name, args...)
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	out, _ := cmd.CombinedOutput()
	return strings.TrimSpace(string(out))
}

func readTrimmedFile(p string, max int) string {
	b, err := os.ReadFile(p)
	if err != nil {
		return ""
	}
	s := strings.NewReplacer("\r", "", "\n", " ").Replace(string(b))
	return trimMax(s, max)
}

func detectMicrocode() string {
	f, err := os.Open("/proc/cpuinfo")
	if err != nil {
		return ""
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "microcode") {
			if parts := strings.SplitN(line, ":", 2); len(parts) == 2 {
				return trimMax(parts[1], 64)
			}
		}
	}
	return ""
}

func detectCPUVulnerabilities() []string {
	entries, err := os.ReadDir("/sys/devices/system/cpu/vulnerabilities")
	if err != nil {
		return []string{}
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	out := make([]string, 0)
	for _, e := range entries {
		if e.IsDir() || len(out) >= 15 {
			continue
		}
		v := readTrimmedFile(filepath.Join("/sys/devices/system/cpu/vulnerabilities", e.Name()), 180)
		if strings.Contains(v, "Vulnerable") {
			out = append(out, trimMax(e.Name()+": "+v, 200))
		}
	}
	return out
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return strings.TrimSpace(s[:i])
	}
	return strings.TrimSpace(s)
}

func epochToISODate(raw string) string {
	sec, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
	if err != nil || sec < 946684800 || sec > 4102444800 {
		return ""
	}
	return time.Unix(sec, 0).UTC().Format("2006-01-02")
}

func collectSoftwareAudit(ctx context.Context) *SoftwareAudit {
	audit := &SoftwareAudit{
		AuditedAt:          time.Now().UTC().Format(time.RFC3339),
		Virtualization:     "unknown",
		OSUpdates:          []OSSecurityUpdate{},
		CPUVulnerabilities: detectCPUVulnerabilities(),
		Components:         []SoftwareComponent{},
	}

	if virt := firstLine(runCmd(ctx, 2*time.Second, "systemd-detect-virt")); virt != "" {
		audit.Virtualization = trimMax(virt, 64)
	}
	audit.BiosVendor = readTrimmedFile("/sys/class/dmi/id/bios_vendor", 128)
	audit.BiosVersion = readTrimmedFile("/sys/class/dmi/id/bios_version", 128)
	audit.BiosDate = readTrimmedFile("/sys/class/dmi/id/bios_date", 64)
	audit.ProductName = readTrimmedFile("/sys/class/dmi/id/product_name", 128)
	audit.Microcode = detectMicrocode()
	if _, err := exec.LookPath("rpm"); err == nil {
		if krel := firstLine(runCmd(ctx, 2*time.Second, "uname", "-r")); krel != "" {
			if kb := firstLine(runCmd(ctx, 2*time.Second, "rpm", "-q", "--qf", "%{BUILDTIME}\n", "kernel-"+krel)); kb != "" {
				audit.KernelBuiltAt = epochToISODate(kb)
			}
		}
	}

	ssOut := runCmd(ctx, 2*time.Second, "ss", "-tlnp")
	listening, pids := parseSSListening(ssOut)

	components := make([]SoftwareComponent, 0, 16)
	seenHost := map[string]bool{}
	seenExe := map[string]bool{}

	addHostComp := func(name, version, detail string, running bool) {
		key := name + ":" + version
		if seenHost[key] || len(components) >= 120 {
			return
		}
		seenHost[key] = true
		components = append(components, SoftwareComponent{
			Name:    trimMax(name, 64),
			Version: trimMax(version, 128),
			Source:  "host",
			Detail:  trimMax(detail, 200),
			Running: running,
		})
	}

	// 1. Inspect listening process executables via /proc/<pid>/exe + common custom paths.
	candidateExes := make([]string, 0, len(pids)+5)
	for _, pid := range pids {
		if target, err := os.Readlink("/proc/" + pid + "/exe"); err == nil {
			target = strings.TrimSuffix(target, " (deleted)")
			if target != "" {
				candidateExes = append(candidateExes, target)
			}
		}
	}
	for _, fallback := range []string{
		"/usr/sbin/nginx",
		"/usr/local/nginx/sbin/nginx",
		"/usr/local/openresty/nginx/sbin/nginx",
		"/usr/local/bin/node",
		"/usr/local/bin/redis-server",
	} {
		if info, err := os.Stat(fallback); err == nil && !info.IsDir() && info.Mode()&0111 != 0 {
			candidateExes = append(candidateExes, fallback)
		}
	}

	for _, exe := range candidateExes {
		if len(seenExe) >= 40 {
			break
		}
		if resolved, err := filepath.EvalSymlinks(exe); err == nil && resolved != "" {
			exe = resolved
		}
		if seenExe[exe] {
			continue
		}
		kind, args, ok := classifyExecutable(exe)
		if !ok {
			continue
		}
		seenExe[exe] = true
		line := firstLine(runCmd(ctx, 2*time.Second, exe, args...))
		if name, ver, matched := parseBinVersion(kind, line); matched {
			addHostComp(name, ver, exe, true)
		}
	}

	// 2. Check standard PATH binaries (base security tools + middleware).
	type binProbe struct {
		bin  string
		kind string
		args []string
	}
	for _, p := range []binProbe{
		{"ssh", "opensshexec", []string{"-V"}},
		{"openssl", "openssl", []string{"version"}},
		{"nginx", "nginx", []string{"-v"}},
		{"openresty", "nginx", []string{"-v"}},
		{"node", "node", []string{"-v"}},
		{"redis-server", "redis", []string{"-v"}},
		{"postgres", "postgres", []string{"-V"}},
		{"mysqld", "mysql", []string{"-V"}},
		{"mariadbd", "mysql", []string{"-V"}},
		{"java", "java", []string{"-version"}},
		{"minio", "minio", []string{"--version"}},
		{"docker", "docker", []string{"--version"}},
	} {
		exe, err := exec.LookPath(p.bin)
		if err != nil {
			continue
		}
		if resolved, err := filepath.EvalSymlinks(exe); err == nil && resolved != "" {
			exe = resolved
		}
		if seenExe[exe] {
			continue
		}
		seenExe[exe] = true
		line := firstLine(runCmd(ctx, 2*time.Second, exe, p.args...))
		if name, ver, matched := parseBinVersion(p.kind, line); matched {
			addHostComp(name, ver, "", isListeningFor(listening, name))
		}
	}

	// 3. Query distro packages (with RPM BUILDTIME) so backport suffixes and build dates are preserved.
	type pkgEntry struct {
		version string
		builtAt string
	}
	pkgMap := map[string]pkgEntry{}
	if _, err := exec.LookPath("rpm"); err == nil {
		out := runCmd(ctx, 3*time.Second, "rpm", "-q", "--qf", "%{NAME} %{VERSION}-%{RELEASE} %{BUILDTIME}\n",
			"openssh-server", "openssl", "glibc", "sudo", "curl", "polkit", "systemd",
			"nginx", "nodejs", "redis", "postgresql-server", "mariadb-server", "mysql-server", "docker-ce", "tomcat", "haproxy")
		for _, line := range strings.Split(out, "\n") {
			if strings.Contains(line, "is not installed") {
				continue
			}
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				if name, ok := mapPackageName(fields[0]); ok {
					built := ""
					if len(fields) >= 3 {
						built = epochToISODate(fields[2])
					}
					pkgMap[name] = pkgEntry{version: fields[1], builtAt: built}
				}
			}
		}
	} else if _, err := exec.LookPath("dpkg-query"); err == nil {
		out := runCmd(ctx, 3*time.Second, "dpkg-query", "-W", "-f=${Package} ${Version}\n",
			"openssh-server", "openssl", "libc6", "sudo", "curl", "policykit-1", "systemd",
			"nginx", "nodejs", "redis-server", "postgresql", "mysql-server", "mariadb-server", "docker-ce", "docker.io", "tomcat9", "tomcat10", "haproxy")
		for _, line := range strings.Split(out, "\n") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				if name, ok := mapPackageName(fields[0]); ok {
					pkgMap[name] = pkgEntry{version: fields[1]}
				}
			}
		}
	}

	// Prefer distro package versions + build dates for openssh/openssl (backport-aware).
	for name, entry := range pkgMap {
		if name == "openssh" || name == "openssl" {
			replaced := false
			for i := range components {
				if components[i].Name == name && components[i].Source == "host" {
					components[i].Version = trimMax(entry.version, 128)
					components[i].Source = "package"
					components[i].BuiltAt = entry.builtAt
					replaced = true
					break
				}
			}
			if !replaced && len(components) < 120 {
				components = append(components, SoftwareComponent{
					Name:    name,
					Version: trimMax(entry.version, 128),
					Source:  "package",
					BuiltAt: entry.builtAt,
				})
			}
			continue
		}
		hasHost := false
		for _, c := range components {
			if c.Name == name && c.Source == "host" {
				hasHost = true
				break
			}
		}
		if !hasHost && len(components) < 120 {
			components = append(components, SoftwareComponent{
				Name:    name,
				Version: trimMax(entry.version, 128),
				Source:  "package",
				BuiltAt: entry.builtAt,
				Running: isListeningFor(listening, name),
			})
		}
	}

	// 3b. Read-only native OS security advisories (dnf/yum updateinfo or apt-get -s security).
	if _, err := exec.LookPath("dnf"); err == nil {
		out := runCmd(ctx, 6*time.Second, "dnf", "-q", "-C", "updateinfo", "list", "cves", "--available")
		upds := parseRpmSecurityLines(out)
		if len(upds) == 0 {
			out = runCmd(ctx, 6*time.Second, "dnf", "-q", "-C", "updateinfo", "list", "security", "--available")
			upds = parseRpmSecurityLines(out)
		}
		if len(upds) > 0 {
			audit.OSUpdateSource = "dnf-updateinfo"
			audit.OSUpdates = upds
		} else {
			audit.OSUpdateSource = "unavailable"
		}
	} else if _, err := exec.LookPath("yum"); err == nil {
		out := runCmd(ctx, 6*time.Second, "yum", "-q", "-C", "updateinfo", "list", "cves")
		upds := parseRpmSecurityLines(out)
		if len(upds) == 0 {
			out = runCmd(ctx, 6*time.Second, "yum", "-q", "-C", "updateinfo", "list", "sec")
			upds = parseRpmSecurityLines(out)
		}
		if len(upds) > 0 {
			audit.OSUpdateSource = "yum-updateinfo"
			audit.OSUpdates = upds
		} else {
			audit.OSUpdateSource = "unavailable"
		}
	} else if _, err := exec.LookPath("apt-get"); err == nil {
		out := runCmd(ctx, 8*time.Second, "apt-get", "-s", "-o", "Debug::NoLocking=true", "upgrade")
		audit.OSUpdateSource = "apt-security"
		audit.OSUpdates = parseAptSecurityLines(out)
	}

	// 4. Running Docker containers.
	if _, err := exec.LookPath("docker"); err == nil {
		out := runCmd(ctx, 4*time.Second, "docker", "ps", "--format", "{{.Names}}\t{{.Image}}\t{{.Ports}}")
		for _, line := range strings.Split(out, "\n") {
			if len(components) >= 120 {
				break
			}
			parts := strings.Split(line, "\t")
			if len(parts) < 2 {
				continue
			}
			cname := strings.TrimSpace(parts[0])
			image := strings.TrimSpace(parts[1])
			if name, ver, ok := extractVersionFromImage(image); ok {
				detail := cname + " (" + image + ")"
				components = append(components, SoftwareComponent{
					Name:    name,
					Version: trimMax(ver, 128),
					Source:  "container",
					Detail:  trimMax(detail, 200),
					Running: true,
				})
			}
		}
	}

	audit.Components = components
	return audit
}
