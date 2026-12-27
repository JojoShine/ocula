package hostmetrics

import (
	"context"
	"encoding/json"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestParseBinVersionAndOpenResty(t *testing.T) {
	cases := []struct {
		kind, input, wantName, wantVer string
	}{
		{"nginx", "nginx version: openresty/1.25.3.1", "nginx", "1.25.3.1"},
		{"nginx", "nginx version: nginx/1.24.0 (Ubuntu)", "nginx", "1.24.0"},
		{"node", "v20.11.0", "node", "20.11.0"},
		{"redis", "Redis server v=7.2.4 sha=00000000:0 malloc=jemalloc-5.3.0", "redis", "7.2.4"},
		{"postgres", "postgres (PostgreSQL) 16.5", "postgres", "16.5"},
		{"opensshexec", "OpenSSH_9.6p1 Ubuntu-3ubuntu13.5, OpenSSL 3.0.13", "openssh", "9.6p1"},
		{"openssl", "OpenSSL 3.0.13 30 Jan 2024", "openssl", "3.0.13"},
		{"minio", "minio version RELEASE.2024-01-16T16-07-38Z", "minio", "RELEASE.2024-01-16T16-07-38Z"},
		{"docker", "Docker version 24.0.7, build afdd53b", "docker", "24.0.7"},
	}
	for _, tc := range cases {
		name, ver, ok := parseBinVersion(tc.kind, tc.input)
		if !ok || name != tc.wantName || ver != tc.wantVer {
			t.Fatalf("parseBinVersion(%q, %q) = (%q, %q, %v), want (%q, %q, true)",
				tc.kind, tc.input, name, ver, ok, tc.wantName, tc.wantVer)
		}
	}
}

func TestExtractVersionFromImage(t *testing.T) {
	cases := []struct {
		image, wantName, wantVer string
		wantOK                   bool
	}{
		{"nginx:1.25.2-alpine", "nginx", "1.25.2", true},
		{"postgres:16-alpine", "postgres", "16", true},
		{"docker.io/library/redis:7.2.5", "redis", "7.2.5", true},
		{"minio/minio:RELEASE.2023-05-04T21-44-30Z", "minio", "RELEASE.2023-05-04T21-44-30Z", true},
		{"nginx:latest", "", "", false},
	}
	for _, tc := range cases {
		name, ver, ok := extractVersionFromImage(tc.image)
		if ok != tc.wantOK || name != tc.wantName || ver != tc.wantVer {
			t.Fatalf("extractVersionFromImage(%q) = (%q, %q, %v), want (%q, %q, %v)",
				tc.image, name, ver, ok, tc.wantName, tc.wantVer, tc.wantOK)
		}
	}
}

func TestParseSSListeningAndClassifyExecutable(t *testing.T) {
	raw := `LISTEN 0 511 0.0.0.0:80 0.0.0.0:* users:(("nginx",pid=1021,fd=6),("nginx",pid=1022,fd=6))
LISTEN 0 511 127.0.0.1:3000 0.0.0.0:* users:(("node",pid=2048,fd=20))`
	procs, pids := parseSSListening(raw)
	if !procs["nginx"] || !procs["node"] {
		t.Fatalf("expected nginx and node in procs, got %v", procs)
	}
	if len(pids) != 3 {
		t.Fatalf("expected 3 unique pids, got %v", pids)
	}
	if kind, _, ok := classifyExecutable("/usr/local/openresty/nginx/sbin/nginx"); !ok || kind != "nginx" {
		t.Fatalf("expected openresty nginx to classify as nginx, got %q %v", kind, ok)
	}
	if kind, _, ok := classifyExecutable("/root/.nvm/versions/node/v20.11.0/bin/node"); !ok || kind != "node" {
		t.Fatalf("expected nvm node to classify as node, got %q %v", kind, ok)
	}
}

func TestSoftwareAuditorCachesAndSerializesEmptyArrays(t *testing.T) {
	var calls atomic.Int32
	auditor := newSoftwareAuditorWithCollector(time.Hour, func(_ context.Context) *SoftwareAudit {
		calls.Add(1)
		return &SoftwareAudit{
			AuditedAt:          "2026-12-25T00:00:00Z",
			Virtualization:     "kvm",
			OSUpdates:          []OSSecurityUpdate{},
			CPUVulnerabilities: []string{},
			Components:         []SoftwareComponent{},
		}
	})

	deadline := time.Now().Add(2 * time.Second)
	var got *SoftwareAudit
	for time.Now().Before(deadline) {
		got = auditor()
		if got != nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if got == nil {
		t.Fatal("expected cached software audit")
	}
	if calls.Load() != 1 {
		t.Fatalf("expected 1 collector call within cache TTL, got %d", calls.Load())
	}
	raw, err := json.Marshal(got)
	if err != nil {
		t.Fatalf("marshal failed: %v", err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("unmarshal failed: %v", err)
	}
	if _, ok := m["cpuVulnerabilities"].([]any); !ok {
		t.Fatalf("expected cpuVulnerabilities JSON array, got %s", string(raw))
	}
	if _, ok := m["components"].([]any); !ok {
		t.Fatalf("expected components JSON array, got %s", string(raw))
	}
	if _, ok := m["osUpdates"].([]any); !ok {
		t.Fatalf("expected osUpdates JSON array, got %s", string(raw))
	}
}

func TestParseRpmAndAptSecurityLines(t *testing.T) {
	rpmOut := `
KYLINSA-2025:0142 Important/Sec. kernel-4.19.90-89.15.v2401.ky10.x86_64
CVE-2024-6387 Critical/Sec. openssh-server-8.8p1-25.p26.ky10.x86_64
`
	rpmUpds := parseRpmSecurityLines(rpmOut)
	if len(rpmUpds) != 2 {
		t.Fatalf("expected 2 rpm security updates, got %d", len(rpmUpds))
	}
	if rpmUpds[0].AdvisoryID != "KYLINSA-2025:0142" || rpmUpds[0].Pkg != "kernel" || rpmUpds[0].Severity != "high" {
		t.Fatalf("unexpected rpm update[0]: %+v", rpmUpds[0])
	}
	if rpmUpds[1].CVEID != "CVE-2024-6387" || rpmUpds[1].Pkg != "openssh-server" || rpmUpds[1].Severity != "critical" {
		t.Fatalf("unexpected rpm update[1]: %+v", rpmUpds[1])
	}

	aptOut := `Inst openssl [3.0.2-0ubuntu1.15] (3.0.2-0ubuntu1.18 Ubuntu:22.04/jammy-security [amd64])
Inst curl [7.81.0-1ubuntu1.16] (7.81.0-1ubuntu1.18 Ubuntu:22.04/jammy-updates [amd64])`
	aptUpds := parseAptSecurityLines(aptOut)
	if len(aptUpds) != 1 || aptUpds[0].Pkg != "openssl" || aptUpds[0].TargetVersion != "3.0.2-0ubuntu1.18" {
		t.Fatalf("unexpected apt updates: %+v", aptUpds)
	}
}

func TestUbuntuSecurityUpdates(t *testing.T) {
	const log = `openssh (1:8.9p1-3ubuntu0.18) jammy-security; urgency=medium
  * SECURITY UPDATE: fix
    - CVE-2024-6387
    - CVE-2024-6387
  * unrelated
    - CVE-2023-1111
openssh (1:8.9p1-3ubuntu0.10) jammy-updates; urgency=medium
  * SECURITY UPDATE: fix
    - CVE-2023-38408
openssh (1:8.2p1) focal-security; urgency=medium
  * SECURITY UPDATE: fix
    - CVE-2022-1234`
	got := ubuntuSecurityUpdates(strings.NewReader(log), "openssh", "1:8.9p1-3ubuntu0.18")
	if strings.Join(got, ",") != "CVE-2024-6387,CVE-2023-38408" {
		t.Fatalf("unexpected security updates: %v", got)
	}
	if len(ubuntuSecurityUpdates(strings.NewReader(log), "openssh", "1:8.9p1-3ubuntu0.10")) != 0 {
		t.Fatal("changelog is for another revision")
	}
}

func TestContainerDatabaseVersion(t *testing.T) {
	if databaseVersion("redis", "Redis server v=7.4.11 sha=00000000:0") != "7.4.11" || databaseImage.MatchString("custom/postgres:16") {
		t.Fatal("invalid container identification")
	}
	for line, want := range map[string]string{
		"postgres (PostgreSQL) 16.16":                "16.16",
		"postgres (PostgreSQL) 18.7 (Debian 18.7-1)": "18.7",
		"Error from daemon 1.2":                      "",
		"postgres (PostgreSQL) 16beta1":              "",
	} {
		if got := databaseVersion("postgres", line); got != want {
			t.Fatalf("%q: %q", line, got)
		}
	}
}

func TestRPMExplicitFixes(t *testing.T) {
	lines := `- Fix CVE-2024-21733,CVE-2023-24998
- DESC: fix CVE-2024-21733
- Related CVE-2023-1234
- Revert fix CVE-2023-1235
- fix path /tmp/CVE-2023-1236`
	if got := strings.Join(rpmFixes(lines), ","); got != "CVE-2024-21733,CVE-2023-24998" {
		t.Fatalf("unexpected RPM evidence %s", got)
	}
}

func TestSystemPackageRevision(t *testing.T) {
	pkg := SoftwareComponent{Name: "redis", Version: "1:7.0.1-3.ky10", Source: "package"}
	bin := SoftwareComponent{Name: "redis", Version: "7.0.1", Source: "host", Running: true, Detail: "/usr/bin/redis-server"}
	got := addSystemPackage([]SoftwareComponent{bin}, pkg)
	if len(got) != 1 || got[0].Version != pkg.Version || !got[0].Running {
		t.Fatal(got)
	}
	bin.Detail = "/usr/local/bin/redis-server"
	got = addSystemPackage([]SoftwareComponent{bin}, pkg)
	if len(got) != 2 || got[0].Source != "host" || got[1].Version != pkg.Version {
		t.Fatal(got)
	}
}
