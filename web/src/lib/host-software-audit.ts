import { readSSH, unseal } from "./ssh-monitor";
import type { DeviceInput } from "./ssh-device";
import type { AdvisorySeverity, HostSoftwareAudit, OsSecurityUpdate, SoftwareComponent } from "./host-advisories";

export const SOFTWARE_AUDIT_TIMEOUT_MS = 45_000;

// Export only explicit fixes for an exact installed RPM and bounded database banners.
export const READ_VERSION_EVIDENCE = String.raw`
if [ ! -f /etc/debian_version ] && command -v rpm >/dev/null 2>&1; then
  timeout 5 rpm -q --qf '@@pkg %{NAME} %{VERSION}-%{RELEASE}\n[%{CHANGELOGTEXT}\n]' openssh-server openssl glibc sudo curl polkit systemd nginx tomcat redis postgresql-server mariadb-server mysql-server haproxy 2>/dev/null |
  awk '
    function emit() { if (ids != "") print "fix",pkg,ver,ids; ids=""; n=0 }
    /^@@pkg / { emit(); pkg=$2; ver=$3; next }
    {
      line=toupper($0)
      if (!sub(/^- *(DESC: *)?(RE)?FIX(ES|ED)?[ :]+/,"",line)) next
      while (n<128 && match(line,/^CVE-[0-9][0-9][0-9][0-9]-[0-9]+/)) {
        id=substr(line,1,RLENGTH)
        if (!seen[pkg,ver,id]++) { ids=ids (n ? "," : "") id; n++ }
        line=substr(line,RLENGTH+1)
        if (!sub(/^[, ]+/,"",line)) break
      }
    }
    END { emit() }'
fi
if command -v docker >/dev/null 2>&1; then
  timeout 3 docker ps --no-trunc --format '{{.ID}} {{.Names}} {{.Image}}' 2>/dev/null |
    head -n 60 | while read -r id name image; do
      case "$id" in ""|*[!a-f0-9]*) continue;; esac
      case "$image" in
        postgres:*|*/library/postgres:*|ocula-haian-postgres:*) db=postgres; binary=postgres ;;
        redis:*|*/library/redis:*) db=redis; binary=redis-server ;;
        *) continue ;;
      esac
      count=$((count+1)); [ "$count" -le 6 ] || break
      timeout 2 docker exec --user "$db" "$id" "$binary" --version 2>/dev/null | head -c 512 |
        awk -v name="$name" -v image="$image" -v db="$db" '
          NR==1 && db=="postgres" && $1=="postgres" && $2=="(PostgreSQL)" {print "dbver",name,image,db,$3}
          NR==1 && db=="redis" && $1=="Redis" && $2=="server" && sub(/^v=/,"",$3) {print "dbver",name,image,db,$3}'
    done
fi
true`;

export function applyVersionEvidence(components: SoftwareComponent[], raw: string) {
  for (const line of raw.split("\n")) {
    const [kind, key, version, value, actual] = line.split(" ");
    if (kind === "fix" && value) {
      const name = key === "openssh-server" ? "openssh" : key === "postgresql-server" ? "postgres"
        : key === "mysql-server" || key === "mariadb-server" ? "mysql" : key;
      const pkg = components.find(c => c.source === "package" && c.name === name && c.version === version);
      const ids = value.split(",").filter(id => /^CVE-\d{4}-\d{4,10}$/.test(id)).slice(0, 128);
      if (pkg && ids.length) pkg.patchedCves = ids;
    } else if (kind === "dbver" && /^\d+\.\d+(?:\.\d+)?$/.test(actual)) {
      const db = components.find(c => c.source === "container" && c.name === value &&
        (c.detail === `${key} (${version})` || c.detail === `${key} (${version} · 暴露端口)`));
      if (db) {
        db.version = actual;
        db.versionSource = "binary";
      }
    }
  }
}

// Strictly read-only, non-intrusive probe for firmware/DMI, kernel/RPM build dates,
// native OS security advisories (Kylin/RHEL dnf/yum updateinfo, Ubuntu/Debian apt security),
// running host middleware (including non-PATH /proc/<pid>/exe), and running Docker containers.
export const READ_SOFTWARE_AUDIT = [
  "export LC_ALL=C",
  `HAS_TO=""; TFLAG=""; if command -v timeout >/dev/null 2>&1; then HAS_TO=1; timeout -k 1 1 true >/dev/null 2>&1 && TFLAG="-k 2" || true; fi`,
  `t() { _s="$1"; shift; if [ -n "$HAS_TO" ]; then timeout $TFLAG "$_s" "$@"; else "$@"; fi; }`,
  `deb=0; if [ -f /etc/debian_version ] && command -v dpkg-query >/dev/null 2>&1; then deb=1; fi`,
  `virt=$(t 2 systemd-detect-virt 2>/dev/null || echo unknown); echo "virt $virt"`,
  `for k in bios_vendor bios_version bios_date product_name; do [ -r "/sys/class/dmi/id/$k" ] && printf 'dmi %s %s\n' "$k" "$(tr -d '\r\n' < "/sys/class/dmi/id/$k" | cut -c1-120)"; done`,
  `awk -F: '/^microcode/{gsub(/^[ \t]+|[ \t]+$/,"",$2); print "microcode",$2; exit}' /proc/cpuinfo 2>/dev/null || true`,
  `for f in /sys/devices/system/cpu/vulnerabilities/*; do [ -r "$f" ] || continue; v=$(head -c 180 "$f" | tr -d '\r\n'); case "$v" in *Vulnerable*) printf 'cpuvuln %s: %s\n' "$(basename "$f")" "$v";; esac; done | head -n 15`,
  `if [ "$deb" = 0 ] && command -v rpm >/dev/null 2>&1; then kb=$(t 4 rpm -q --qf '%{BUILDTIME}\n' "kernel-$(uname -r)" 2>/dev/null | head -n 1 || true); [ -n "$kb" ] && case "$kb" in *[!0-9]*) ;; *) echo "kbuilt $kb" ;; esac; fi`,
  `echo "arch $(uname -m 2>/dev/null || true)"`,
  `echo "unamev $(uname -v 2>/dev/null || true)"`,
  `t 2 ss -tlnp 2>/dev/null | grep -oE '"[^"]+"' | tr -d '"' | sort -u | head -n 40 | awk '{print "listen",$0}' || true`,
  `{ t 2 ss -tlnp 2>/dev/null | grep -oE 'pid=[0-9]+' | cut -d= -f2 | sort -u | while read p; do readlink -f "/proc/$p/exe" 2>/dev/null || true; done; for c in /usr/sbin/nginx /usr/local/nginx/sbin/nginx /usr/local/openresty/nginx/sbin/nginx /usr/local/bin/node /usr/local/bin/redis-server /usr/sbin/haproxy; do [ -x "$c" ] && echo "$c"; done; } | sort -u | head -n 40 | while read exe; do
    base=$(basename "$exe")
    case "$base" in
      nginx|openresty) out=$(t 2 "$exe" -v 2>&1 | head -n 1 || true); [ -n "$out" ] && printf 'procbin nginx %s\t%s\n' "$exe" "$out" ;;
      node|nodejs) out=$(t 2 "$exe" -v 2>/dev/null | head -n 1 || true); [ -n "$out" ] && printf 'procbin node %s\t%s\n' "$exe" "$out" ;;
      redis-server) out=$(t 2 "$exe" -v 2>/dev/null | head -n 1 || true); [ -n "$out" ] && printf 'procbin redis %s\t%s\n' "$exe" "$out" ;;
      postgres|postmaster) out=$(t 2 "$exe" -V 2>/dev/null | head -n 1 || true); [ -n "$out" ] && printf 'procbin postgres %s\t%s\n' "$exe" "$out" ;;
      mysqld|mariadbd) out=$(t 2 "$exe" -V 2>/dev/null | head -n 1 || true); [ -n "$out" ] && printf 'procbin mysql %s\t%s\n' "$exe" "$out" ;;
      java) out=$(t 3 "$exe" -version 2>&1 | head -n 1 || true); [ -n "$out" ] && printf 'procbin java %s\t%s\n' "$exe" "$out" ;;
      minio) out=$(t 2 "$exe" --version 2>/dev/null | head -n 1 || true); [ -n "$out" ] && printf 'procbin minio %s\t%s\n' "$exe" "$out" ;;
      haproxy) out=$(t 2 "$exe" -v 2>/dev/null | head -n 1 || true); [ -n "$out" ] && printf 'procbin haproxy %s\t%s\n' "$exe" "$out" ;;
    esac
  done || true`,
  `command -v ssh >/dev/null 2>&1 && t 2 ssh -V 2>&1 | head -n 1 | awk '{print "bin opensshexec",$0}' || true`,
  `command -v openssl >/dev/null 2>&1 && t 2 openssl version 2>/dev/null | head -n 1 | awk '{print "bin openssl",$0}' || true`,
  `command -v nginx >/dev/null 2>&1 && t 2 nginx -v 2>&1 | head -n 1 | awk '{print "bin nginx",$0}' || true`,
  `command -v node >/dev/null 2>&1 && t 2 node -v 2>/dev/null | head -n 1 | awk '{print "bin node",$0}' || true`,
  `command -v redis-server >/dev/null 2>&1 && t 2 redis-server -v 2>/dev/null | head -n 1 | awk '{print "bin redis",$0}' || true`,
  `command -v postgres >/dev/null 2>&1 && t 2 postgres -V 2>/dev/null | head -n 1 | awk '{print "bin postgres",$0}' || true`,
  `command -v mysqld >/dev/null 2>&1 && t 2 mysqld -V 2>/dev/null | head -n 1 | awk '{print "bin mysql",$0}' || true`,
  `command -v java >/dev/null 2>&1 && t 3 java -version 2>&1 | head -n 1 | awk '{print "bin java",$0}' || true`,
  `command -v minio >/dev/null 2>&1 && t 2 minio --version 2>/dev/null | head -n 1 | awk '{print "bin minio",$0}' || true`,
  `command -v haproxy >/dev/null 2>&1 && t 2 haproxy -v 2>/dev/null | head -n 1 | awk '{print "bin haproxy",$0}' || true`,
  `command -v docker >/dev/null 2>&1 && t 2 docker --version 2>/dev/null | head -n 1 | awk '{print "bin docker",$0}' || true`,
  `if [ "$deb" = 0 ] && command -v rpm >/dev/null 2>&1; then t 5 rpm -q --qf 'pkg %{NAME} %{VERSION}-%{RELEASE} %{BUILDTIME}\n' openssh-server openssl glibc sudo curl polkit systemd nginx nodejs redis postgresql-server mariadb-server mysql-server docker-ce tomcat haproxy 2>/dev/null | grep -v 'is not installed' || true; elif command -v dpkg-query >/dev/null 2>&1; then t 5 dpkg-query -W -f='pkg \${Package} \${Version} \${db:Status-Status}\n' openssh-server openssl libc6 sudo curl policykit-1 systemd nginx nodejs redis-server postgresql mysql-server mariadb-server docker-ce docker.io tomcat9 tomcat10 haproxy 2>/dev/null | awk '$4 == "installed" {print $1,$2,$3}' || true; fi`,
  // Strictly read-only OS repository security advisory check (Kylin/RHEL dnf/yum updateinfo, Ubuntu/Debian apt -s).
  // Try local cache (-C) first and attempt at most one bounded online query so offline/intranet hosts never stall.
  `if [ "$deb" = 0 ] && command -v dnf >/dev/null 2>&1; then
    out=$(t 4 dnf -q -C updateinfo list cves --available 2>/dev/null | grep -E '^(CVE-|KYLINSA-|RHSA-|RLSA-|ELSA-)' | head -n 60 || true)
    if [ -z "$out" ]; then out=$(t 4 dnf -q -C updateinfo list security --available 2>/dev/null | grep -E '^(CVE-|KYLINSA-|RHSA-|RLSA-|ELSA-)' | head -n 60 || true); fi
    if [ -z "$out" ]; then
      raw=$(t 5 dnf -q updateinfo list cves --available 2>/dev/null); rc=$?
      if [ "$rc" -eq 0 ]; then
        out=$(printf '%s\n' "$raw" | grep -E '^(CVE-|KYLINSA-|RHSA-|RLSA-|ELSA-)' | head -n 60 || true)
        if [ -z "$out" ]; then out=$(t 5 dnf -q updateinfo list security --available 2>/dev/null | grep -E '^(CVE-|KYLINSA-|RHSA-|RLSA-|ELSA-)' | head -n 60 || true); fi
      fi
    fi
    if [ -n "$out" ]; then echo "secsrc dnf-updateinfo"; printf '%s\n' "$out" | awk '{print "secupd",$1,$2,$3}'; else echo "secsrc unavailable"; fi
  elif [ "$deb" = 0 ] && command -v yum >/dev/null 2>&1; then
    out=$(t 4 yum -q -C updateinfo list cves 2>/dev/null | grep -E '^(CVE-|KYLINSA-|RHSA-|RLSA-|ELSA-)' | head -n 60 || true)
    if [ -z "$out" ]; then out=$(t 4 yum -q -C updateinfo list sec 2>/dev/null | grep -E '^(CVE-|KYLINSA-|RHSA-|RLSA-|ELSA-)' | head -n 60 || true); fi
    if [ -z "$out" ]; then
      raw=$(t 5 yum -q updateinfo list cves 2>/dev/null); rc=$?
      if [ "$rc" -eq 0 ]; then
        out=$(printf '%s\n' "$raw" | grep -E '^(CVE-|KYLINSA-|RHSA-|RLSA-|ELSA-)' | head -n 60 || true)
        if [ -z "$out" ]; then out=$(t 5 yum -q updateinfo list sec 2>/dev/null | grep -E '^(CVE-|KYLINSA-|RHSA-|RLSA-|ELSA-)' | head -n 60 || true); fi
      fi
    fi
    if [ -n "$out" ]; then echo "secsrc yum-updateinfo"; printf '%s\n' "$out" | awk '{print "secupd",$1,$2,$3}'; else echo "secsrc unavailable"; fi
  elif command -v apt-get >/dev/null 2>&1; then
    out=$(t 6 apt-get -s -o Debug::NoLocking=true upgrade 2>/dev/null | grep -E '^Inst ' | grep -i 'security' | head -n 60 || true)
    if [ -n "$out" ]; then echo "secsrc apt-security"; printf '%s\n' "$out" | awk '{print "aptsec",$0}'; else echo "secsrc apt-security"; fi
  fi`,
  `if command -v docker >/dev/null 2>&1; then t 3 docker ps --format 'ctr {{.Names}}\t{{.Image}}\t{{.Ports}}' 2>/dev/null | head -n 60 || true; fi`,
  READ_VERSION_EVIDENCE,
].join("\n");

function epochToIsoDate(raw?: string): string | undefined {
  if (!raw || !/^\d{9,12}$/.test(raw.trim())) return undefined;
  const sec = Number(raw.trim());
  if (!Number.isFinite(sec) || sec < 946684800 || sec > 4102444800) return undefined;
  return new Date(sec * 1000).toISOString().slice(0, 10);
}

function parseUnameDate(text: string): string | undefined {
  // e.g. "#1 SMP Fri Jan 12 10:22:33 CST 2024"
  const m = text.match(/\b(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+(\d{1,2})\s+\d{2}:\d{2}:\d{2}\s+[A-Z0-9+-]+\s+(20\d{2})\b/);
  if (!m) return undefined;
  const months: Record<string, string> = {
    Jan: "01", Feb: "02", Mar: "03", Apr: "04", May: "05", Jun: "06",
    Jul: "07", Aug: "08", Sep: "09", Oct: "10", Nov: "11", Dec: "12",
  };
  const mo = months[m[1]];
  if (!mo) return undefined;
  return `${m[3]}-${mo}-${m[2].padStart(2, "0")}`;
}

function mapUpdateSeverity(raw: string): AdvisorySeverity {
  const s = raw.toLowerCase();
  if (s.includes("crit")) return "critical";
  if (s.includes("imp") || s.includes("high")) return "high";
  if (s.includes("mod") || s.includes("med")) return "medium";
  return "low";
}

function splitRpmNevra(nevra: string): { pkg: string; targetVersion?: string } {
  // e.g. openssh-server-8.8p1-25.p26.ky10.x86_64 -> pkg=openssh-server, targetVersion=8.8p1-25.p26.ky10.x86_64
  const m = nevra.match(/^([a-zA-Z0-9_+.-]+?)-(\d[^-]*-[^-]+)$/);
  if (m) return { pkg: m[1], targetVersion: m[2] };
  return { pkg: nevra };
}

function extractVersionFromImage(image: string): { name: string; version: string } | null {
  const clean = image.split("@")[0];
  const lastSlash = clean.lastIndexOf("/");
  const base = clean.slice(lastSlash + 1);
  const [repoRaw, tagRaw] = base.split(":");
  const repo = (repoRaw ?? "").toLowerCase();
  const tag = tagRaw ?? "";
  if (!tag || tag === "latest" || tag === "stable" || tag === "alpine") return null;

  if (repo === "nginx" || repo.endsWith("-nginx") || repo === "openresty") {
    const m = tag.match(/(\d+\.\d+(?:\.\d+)?)/);
    if (m) return { name: "nginx", version: m[1] };
  }
  if (repo === "node" || repo === "nodejs") {
    const m = tag.match(/^v?(\d+(?:\.\d+(?:\.\d+)?)?)/);
    if (m) return { name: "node", version: m[1] };
  }
  if (repo === "redis" || repo === "postgres" || repo === "postgresql" || repo.endsWith("-postgres")) {
    const m = tag.match(/^(\d+(?:\.\d+){0,2})(?:-|$)/);
    if (m) return { name: repo === "redis" ? "redis" : "postgres", version: m[1] };
  }
  if (repo === "mysql" || repo === "mariadb") {
    const m = tag.match(/(\d+\.\d+(?:\.\d+)?)/);
    if (m) return { name: "mysql", version: m[1] };
  }
  if (repo === "minio") {
    const m = tag.match(/(RELEASE\.\d{4}-\d{2}-\d{2}[^\s]*)/i);
    if (m) return { name: "minio", version: m[1] };
  }
  if (repo === "openjdk" || repo === "eclipse-temurin" || repo === "amazoncorretto") {
    const m = tag.match(/^(\d+(?:\.\d+(?:\.\d+)?)?)/);
    if (m) return { name: "java", version: m[1] };
  }
  if (repo === "tomcat") {
    const m = tag.match(/(\d+\.\d+(?:\.\d+)?)/);
    if (m) return { name: "tomcat", version: m[1] };
  }
  if (repo === "nacos-server" || repo === "nacos") {
    const m = tag.match(/v?(\d+\.\d+(?:\.\d+)?)/i);
    if (m) return { name: "nacos", version: m[1] };
  }
  if (repo === "haproxy") {
    const m = tag.match(/(\d+\.\d+(?:\.\d+)?)/);
    if (m) return { name: "haproxy", version: m[1] };
  }
  return null;
}

function parseBinVersion(kind: string, text: string): { name: string; version: string } | null {
  if (kind === "opensshexec") {
    const m = text.match(/OpenSSH_([0-9.]+p\d+|[0-9.]+)/i);
    return m ? { name: "openssh", version: m[1] } : null;
  }
  if (kind === "openssl") {
    const m = text.match(/OpenSSL\s+([0-9.]+[a-z]?)/i);
    return m ? { name: "openssl", version: m[1] } : null;
  }
  if (kind === "nginx") {
    const m = text.match(/(?:nginx|openresty)\/([0-9.]+)/i);
    return m ? { name: "nginx", version: m[1] } : null;
  }
  if (kind === "node") {
    const m = text.match(/v?([0-9]+\.[0-9]+\.[0-9]+)/);
    return m ? { name: "node", version: m[1] } : null;
  }
  if (kind === "redis") {
    const m = text.match(/v=([0-9.]+)/i) ?? text.match(/([0-9]+\.[0-9]+\.[0-9]+)/);
    return m ? { name: "redis", version: m[1] } : null;
  }
  if (kind === "postgres") {
    const m = text.match(/(\d+(?:\.\d+)+)/);
    return m ? { name: "postgres", version: m[1] } : null;
  }
  if (kind === "mysql") {
    const m = text.match(/Ver\s+([0-9.]+)/i);
    return m ? { name: "mysql", version: m[1] } : null;
  }
  if (kind === "java") {
    const m = text.match(/"([^"]+)"/);
    return m ? { name: "java", version: m[1] } : null;
  }
  if (kind === "minio") {
    const m = text.match(/(RELEASE\.\d{4}-\d{2}-\d{2}[^\s]*)/i);
    return m ? { name: "minio", version: m[1] } : null;
  }
  if (kind === "haproxy") {
    const m = text.match(/version\s+([0-9.]+)/i);
    return m ? { name: "haproxy", version: m[1] } : null;
  }
  if (kind === "docker") {
    const m = text.match(/version\s+([0-9.]+)/i);
    return m ? { name: "docker", version: m[1] } : null;
  }
  return null;
}

export function parseSoftwareAuditOutput(raw: string, auditedAt = new Date().toISOString()): HostSoftwareAudit {
  let virtualization = "unknown";
  let biosVendor: string | undefined;
  let biosVersion: string | undefined;
  let biosDate: string | undefined;
  let productName: string | undefined;
  let microcode: string | undefined;
  let kernelBuiltAt: string | undefined;
  let osUpdateSource: string | undefined;
  const cpuVulnerabilities: string[] = [];
  const listeners = new Set<string>();
  const pkgInfo = new Map<string, { version: string; builtAt?: string }>();
  const components: SoftwareComponent[] = [];
  const seenBins = new Set<string>();
  const osUpdates: OsSecurityUpdate[] = [];
  const seenUpdates = new Set<string>();

  for (const rawLine of raw.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;
    if (line.startsWith("virt ")) {
      virtualization = line.slice(5).trim() || "unknown";
    } else if (line.startsWith("dmi ")) {
      const rest = line.slice(4);
      const sp = rest.indexOf(" ");
      if (sp > 0) {
        const key = rest.slice(0, sp);
        const val = rest.slice(sp + 1).trim();
        if (val) {
          if (key === "bios_vendor") biosVendor = val;
          else if (key === "bios_version") biosVersion = val;
          else if (key === "bios_date") biosDate = val;
          else if (key === "product_name") productName = val;
        }
      }
    } else if (line.startsWith("microcode ")) {
      microcode = line.slice(10).trim() || undefined;
    } else if (line.startsWith("kbuilt ")) {
      kernelBuiltAt = epochToIsoDate(line.slice(7)) ?? kernelBuiltAt;
    } else if (line.startsWith("unamev ")) {
      if (!kernelBuiltAt) kernelBuiltAt = parseUnameDate(line.slice(7));
    } else if (line.startsWith("cpuvuln ")) {
      cpuVulnerabilities.push(line.slice(8).trim().slice(0, 200));
    } else if (line.startsWith("listen ")) {
      listeners.add(line.slice(7).trim().toLowerCase());
    } else if (line.startsWith("secsrc ")) {
      osUpdateSource = line.slice(7).trim().slice(0, 64) || undefined;
    } else if (line.startsWith("secupd ")) {
      const parts = line.slice(7).trim().split(/\s+/);
      if (parts.length >= 3 && osUpdates.length < 80) {
        const advisoryId = parts[0].slice(0, 64);
        const severity = mapUpdateSeverity(parts[1]);
        const { pkg, targetVersion } = splitRpmNevra(parts[2]);
        const dedup = `${advisoryId}:${pkg}`;
        if (!seenUpdates.has(dedup)) {
          seenUpdates.add(dedup);
          osUpdates.push({
            advisoryId,
            severity,
            pkg: pkg.slice(0, 128),
            ...(targetVersion ? { targetVersion: targetVersion.slice(0, 128) } : {}),
            ...(advisoryId.startsWith("CVE-") ? { cveId: advisoryId.slice(0, 40) } : {}),
          });
        }
      }
    } else if (line.startsWith("aptsec ")) {
      // e.g. aptsec Inst openssl [3.0.2-0ubuntu1.15] (3.0.2-0ubuntu1.18 Ubuntu:22.04/jammy-security [amd64])
      const m = line.slice(7).match(/^Inst\s+(\S+)\s+\[[^\]]+\]\s+\(([^\s)]+)/);
      if (m && osUpdates.length < 80) {
        const pkg = m[1].slice(0, 128);
        const targetVersion = m[2].slice(0, 128);
        const advisoryId = `APT-SEC:${pkg}`;
        if (!seenUpdates.has(advisoryId)) {
          seenUpdates.add(advisoryId);
          osUpdates.push({ advisoryId, severity: "high", pkg, targetVersion });
        }
      }
    } else if (line.startsWith("pkg ")) {
      const parts = line.slice(4).trim().split(/\s+/);
      if (parts.length >= 2) {
        const pkg = parts[0].toLowerCase();
        const ver = parts[1];
        const builtAt = epochToIsoDate(parts[2]);
        const norm = pkg.startsWith("openssh") ? "openssh"
          : pkg === "openssl" ? "openssl"
          : pkg === "glibc" || pkg === "libc6" ? "glibc"
          : pkg === "sudo" ? "sudo"
          : pkg === "curl" ? "curl"
          : pkg.startsWith("polkit") || pkg.startsWith("policykit") ? "polkit"
          : pkg === "systemd" ? "systemd"
          : pkg === "nginx" ? "nginx"
          : pkg === "nodejs" ? "node"
          : pkg.startsWith("redis") ? "redis"
          : pkg.startsWith("postgresql") ? "postgres"
          : pkg.startsWith("mariadb") || pkg.startsWith("mysql") ? "mysql"
          : pkg.startsWith("docker") ? "docker"
          : pkg.startsWith("tomcat") ? "tomcat"
          : pkg === "haproxy" ? "haproxy"
          : pkg;
        pkgInfo.set(norm, { version: ver, builtAt });
      }
    } else if (line.startsWith("procbin ")) {
      const tabIdx = line.indexOf("\t");
      if (tabIdx > 0) {
        const left = line.slice(8, tabIdx).trim();
        const text = line.slice(tabIdx + 1).trim();
        const sp = left.indexOf(" ");
        if (sp > 0) {
          const kind = left.slice(0, sp);
          const exePath = left.slice(sp + 1).trim();
          const parsed = parseBinVersion(kind, text);
          const dedupKey = parsed ? `${parsed.name}:${parsed.version}` : "";
          if (parsed && !seenBins.has(dedupKey)) {
            seenBins.add(dedupKey);
            seenBins.add(parsed.name);
            components.push({
              name: parsed.name,
              version: parsed.version,
              source: "host",
              detail: exePath.slice(0, 180),
              running: true,
            });
          }
        }
      }
    } else if (line.startsWith("bin ")) {
      const rest = line.slice(4);
      const sp = rest.indexOf(" ");
      if (sp > 0) {
        const kind = rest.slice(0, sp);
        const text = rest.slice(sp + 1);
        const parsed = parseBinVersion(kind, text);
        if (parsed && !seenBins.has(parsed.name)) {
          seenBins.add(parsed.name);
          const running = parsed.name === "openssh" || parsed.name === "openssl" || parsed.name === "docker"
            ? true
            : [...listeners].some(l => l.includes(parsed.name) || (parsed.name === "postgres" && l.includes("postmaster")));
          components.push({
            name: parsed.name,
            version: parsed.version,
            source: "host",
            running,
          });
        }
      }
    } else if (line.startsWith("ctr ")) {
      const cols = line.slice(4).split("\t");
      const cname = cols[0]?.trim() ?? "";
      const image = cols[1]?.trim() ?? "";
      const ports = cols[2]?.trim() ?? "";
      if (!cname || !image) continue;
      const detected = extractVersionFromImage(image);
      if (detected) {
        components.push({
          name: detected.name,
          version: detected.version,
          source: "container",
          detail: `${cname} (${image}${ports ? " · 暴露端口" : ""})`.slice(0, 200),
          running: true,
        });
      }
    }
  }

  // Keep custom installs and containers separate from the system package.
  for (const [name, info] of pkgInfo.entries()) {
    const upstream = info.version.replace(/^\d+:/, "").split("-")[0];
    const binary = components.find(c => c.name === name && c.source === "host" && c.version === upstream
      && (!c.detail || /^\/usr\/(s?bin)\/[^/]+$/.test(c.detail)));
    if (binary) {
      Object.assign(binary, info, { source: "package" });
      continue;
    }
    if (components.length >= 120) continue;
    components.push({
      name,
      version: info.version.slice(0, 128),
      source: "package",
      ...(info.builtAt ? { builtAt: info.builtAt } : {}),
    });
  }

  applyVersionEvidence(components, raw);
  return {
    architecture:raw.match(/^arch ([\w.-]{1,32})$/m)?.[1],
    auditedAt,
    virtualization,
    ...(biosVendor ? { biosVendor } : {}),
    ...(biosVersion ? { biosVersion } : {}),
    ...(biosDate ? { biosDate } : {}),
    ...(productName ? { productName } : {}),
    ...(microcode ? { microcode } : {}),
    ...(kernelBuiltAt ? { kernelBuiltAt } : {}),
    ...(osUpdateSource ? { osUpdateSource } : {}),
    osUpdates: osUpdates.slice(0, 80),
    cpuVulnerabilities: cpuVulnerabilities.slice(0, 20),
    components: components.slice(0, 120),
  };
}

export async function auditHostSoftware(device: DeviceInput, sealed: string): Promise<HostSoftwareAudit> {
  const secret = unseal(device, sealed);
  const raw = await readSSH(device, { device, secret }, READ_SOFTWARE_AUDIT, SOFTWARE_AUDIT_TIMEOUT_MS);
  return parseSoftwareAuditOutput(raw);
}
