package hostmetrics

import (
	"bufio"
	"io"
	"regexp"
	"strings"
)

var (
	databaseImage = regexp.MustCompile(`^(?:docker\.io/)?(?:library/)?(postgres|redis)(?:[:@]|$)`)
	redisBanner   = regexp.MustCompile(`^Redis server v=([0-9]+\.[0-9]+\.[0-9]+)(?:\s|$)`)
	pgBanner      = regexp.MustCompile(`^postgres \(PostgreSQL\) ([0-9]+\.[0-9]+(?:\.[0-9]+)?)(?:\s|$)`)
	debHeader     = regexp.MustCompile(`^([a-z0-9+.-]+) \(([^)]+)\) ([a-z]+)(?:-security|-updates)?;`)
	securityID    = regexp.MustCompile(`^    - (CVE-[0-9]{4}-[0-9]{4,10})$`)
)

func databaseVersion(name, line string) string {
	banner := pgBanner
	if name == "redis" {
		banner = redisBanner
	}
	if m := banner.FindStringSubmatch(line); m != nil {
		return m[1]
	}
	return ""
}

// Only count explicit security fixes in the installed revision's release series.
// A patch filename or a passing mention is not evidence of a fix.
func ubuntuSecurityUpdates(r io.Reader, source, installed string) []string {
	sc := bufio.NewScanner(io.LimitReader(r, 512<<10))
	var ids []string
	seen := map[string]bool{}
	release := ""
	security := false
	for sc.Scan() && len(ids) < 128 {
		line := sc.Text()
		if release == "" || (line != "" && line[0] != ' ') {
			header := debHeader.FindStringSubmatch(line)
			if header == nil || header[1] != source {
				break
			}
			if release == "" {
				if header[2] != installed {
					return nil
				}
				release = header[3]
			}
			if header[3] != release {
				break
			}
			security = false
		} else if strings.HasPrefix(line, "  * ") {
			security = strings.HasPrefix(line, "  * SECURITY UPDATE:") && !strings.Contains(strings.ToLower(line), "revert")
		} else if security {
			if m := securityID.FindStringSubmatch(line); m != nil && !seen[m[1]] {
				ids = append(ids, m[1])
				seen[m[1]] = true
			}
		}
	}
	return ids
}

// Keep only identifiers in explicit fix lists, never the changelog body.
var rpmFixLine = regexp.MustCompile(`(?im)^-\s*(?:DESC:\s*)?(?:re)?fix(?:es|ed)?[ :]+(CVE-[0-9]{4}-[0-9]{4,10}(?:[, ]+CVE-[0-9]{4}-[0-9]{4,10})*)\b`)

func rpmFixes(log string) []string {
	var ids []string
	seen := make(map[string]bool)
	for _, m := range rpmFixLine.FindAllStringSubmatch(log, 256) {
		for _, id := range strings.Fields(strings.ReplaceAll(strings.ToUpper(m[1]), ",", " ")) {
			if !seen[id] {
				seen[id] = true
				ids = append(ids, id)
				if len(ids) >= 128 {
					return ids
				}
			}
		}
	}
	return ids
}

func addSystemPackage(components []SoftwareComponent, pkg SoftwareComponent) []SoftwareComponent {
	upstream := pkg.Version
	if _, v, ok := strings.Cut(upstream, ":"); ok {
		upstream = v
	}
	upstream, _, _ = strings.Cut(upstream, "-")
	for i, c := range components {
		if c.Source == "host" && c.Name == pkg.Name && c.Version == upstream &&
			(strings.HasPrefix(c.Detail, "/usr/bin/") || strings.HasPrefix(c.Detail, "/usr/sbin/")) {
			pkg.Running, pkg.Detail = c.Running, c.Detail
			components[i] = pkg
			return components
		}
	}
	if len(components) < 120 {
		components = append(components, pkg)
	}
	return components
}
