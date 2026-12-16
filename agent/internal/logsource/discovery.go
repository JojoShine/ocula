package logsource

import (
	"encoding/json"
	"encoding/xml"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"ocula/agent/internal/protocol"
)

var (
	privateLog        = regexp.MustCompile("(?i)(^|[/_.-])(auth|secure|messages|syslog|audit|postgres(ql)?|mysql[d]?|redis|mongo[d]?|error|debug|secret|password|token|credentials|shadow)([/_.-]|$)")
	logName           = regexp.MustCompile("(?i)([.]log|[.]jsonl|[.]ndjson|access[_-]?log|access[^/]*[.]txt)$")
	discoveredFormats atomic.Pointer[map[string]string]
)

type serviceProcess struct {
	protocol.LogService
	pid, cwd string
	mounts   map[string]string
	writers  []string
	args     []string
}

// Only correlate listening sockets held by this service, never connect to a port.
func (p *serviceProcess) descriptors() {
	sockets := map[string]bool{}
	dir, err := os.Open(p.pid + "/fd")
	if err != nil {
		return
	}
	defer dir.Close()
	names, _ := dir.Readdirnames(256)
	for _, fd := range names {
		target, err := os.Readlink(p.pid + "/fd/" + fd)
		if err != nil {
			continue
		}
		if strings.HasPrefix(target, "socket:[") {
			sockets[strings.TrimSuffix(target[8:], "]")] = true
			continue
		}
		if !validPath(target) || !logName.MatchString(target) || privateLog.MatchString(target) {
			continue
		}
		for _, line := range strings.Split(readConfig(p.pid+"/fdinfo/"+fd), "\n") {
			if flags, ok := strings.CutPrefix(line, "flags:"); ok {
				n, err := strconv.ParseInt(strings.TrimSpace(flags), 8, 64)
				if err == nil && n&3 != 0 {
					p.writers = append(p.writers, target)
				}
				break
			}
		}
	}
	if len(sockets) == 0 {
		return
	}
	for _, name := range []string{"tcp", "tcp6"} {
		for _, line := range strings.Split(readConfig(p.pid+"/net/"+name), "\n") {
			f := strings.Fields(line)
			if len(f) < 10 || f[3] != "0A" || !sockets[f[9]] {
				continue
			}
			_, hex, ok := strings.Cut(f[1], ":")
			if n, err := strconv.ParseUint(hex, 16, 16); ok && err == nil && n > 0 {
				if p.Port != 0 && p.Port != int(n) {
					p.Port = 0
					return
				}
				p.Port = int(n)
			}
		}
	}
}

func (p serviceProcess) option(keys ...string) string {
	for i, arg := range p.args {
		for _, key := range keys {
			if arg == key && i+1 < len(p.args) {
				return p.args[i+1]
			}
			if value, ok := strings.CutPrefix(arg, key+"="); ok {
				return value
			}
		}
	}
	return ""
}

func processes(root string) []serviceProcess {
	dir, err := os.Open(root)
	if err != nil {
		return nil
	}
	defer dir.Close()
	names, _ := dir.Readdirnames(4096)
	var result []serviceProcess
	for _, name := range names {
		if len(result) >= 48 {
			break
		}
		if _, err := strconv.ParseUint(name, 10, 32); err != nil {
			continue
		}
		p := serviceProcess{pid: filepath.Join(root, name), mounts: map[string]string{}}
		comm := strings.TrimSpace(readConfig(p.pid + "/comm"))
		switch comm {
		case "node", "nodejs":
			p.Service = "node"
		case "apache2", "httpd":
			p.Service = "apache"
		case "nginx", "openresty":
			p.Service = comm
		case "java":
			p.Service = "spring_boot"
		default:
			continue
		}
		line := strings.TrimRight(readConfig(p.pid+"/cmdline"), "\x00")
		p.args = strings.Split(line, "\x00")
		if strings.Contains(line, "master process") {
			p.args = strings.Fields(line)
		}
		if comm == "java" {
			if p.option("-Dcatalina.base", "-Dcatalina.home") != "" {
				p.Service = "tomcat"
			} else if !strings.Contains(line, "spring") && !strings.Contains(line, "Spring") && p.option("--logging.file.name", "-Dlogging.file.name", "--server.tomcat.basedir") == "" {
				p.Service = "java"
			}
		}
		if comm == "nginx" && strings.Contains(line, "openresty") {
			p.Service = "openresty"
		}
		p.cwd, _ = os.Readlink(p.pid + "/cwd")
		p.descriptors()
		if n, err := strconv.ParseUint(p.option("--server.port", "-Dserver.port", "--port"), 10, 16); err == nil && n > 0 {
			p.Port = int(n)
		}
		for _, row := range strings.Split(readConfig(p.pid+"/mountinfo"), "\n") {
			f := strings.Fields(row)
			if len(f) > 5 && f[3] != "/" && f[4] != "/" && validPath(f[3]) && validPath(f[4]) {
				p.mounts[strings.ReplaceAll(f[4], "\\040", " ")] = strings.ReplaceAll(f[3], "\\040", " ")
			}
		}
		result = append(result, p)
	}
	return result
}

// Bind mounts may be nested. Prefer the most specific mount and require
// the same file in both namespaces before advertising a stable host path.
func (p serviceProcess) hostPath(path string) (string, bool) {
	best := ""
	for mount := range p.mounts {
		if len(mount) > len(best) && (path == mount || strings.HasPrefix(path, mount+"/")) {
			best = mount
		}
	}
	local := path
	if best != "" {
		local = filepath.Join(p.mounts[best], strings.TrimPrefix(path, best))
	}
	if p.pid != "" {
		if _, err := os.Stat(p.pid + "/root"); err == nil {
			a, e1 := os.Stat(p.pid + "/root" + path)
			b, e2 := os.Stat(local)
			if e1 == nil && best != "" && (e2 != nil || !os.SameFile(a, b)) {
				if here, err := os.Stat(path); err == nil && os.SameFile(a, here) {
					return path, false
				}
			}
			if e1 != nil || e2 != nil || !os.SameFile(a, b) {
				return "", false
			}
		}
	}
	return local, best != ""
}

type inventory struct {
	protocol.LogSourceResult
	seen     map[string]int
	formats  map[string]string
	attempts int
}

func (d *inventory) add(p serviceProcess, path, source, format, host string) {
	if path == "" || strings.ContainsAny(path, "$\r\n|") || d.attempts >= 256 {
		return
	}
	path = resolve(p.cwd, path)
	if !validPath(path) || (!logName.MatchString(path) && source != "nginx_config" && source != "apache_config" && source != "tomcat_config") || privateLog.MatchString(path) {
		return
	}
	d.attempts++
	path, mounted := p.hostPath(path)
	if !validPath(path) || privateLog.MatchString(path) || strings.HasPrefix(path, "/etc/") || strings.HasPrefix(path, "/proc/") || strings.HasPrefix(path, "/dev/") || strings.HasPrefix(path, "/sys/") {
		return
	}
	if i, ok := d.seen[path]; ok {
		c := &d.Candidates[i]
		c.Writing = c.Writing || source == "process"
		c.Mounted = c.Mounted || mounted
		if c.Service == "" || (p.Service == "openresty" && c.Service == "nginx") {
			c.Service = p.Service
		}
		if host != "" && c.Host != host && c.Source == "nginx_config" {
			c.Host = ""
		}
		if c.Port == 0 {
			c.Port = p.Port
		}
		return
	}
	if len(d.Candidates) >= maxCandidates {
		return
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return
	}
	c := protocol.LogSourceCandidate{Path: path, Source: source, LogService: p.LogService, Writing: source == "process", Mounted: mounted,
		ModifiedAt: info.ModTime().UTC().Format(time.RFC3339), Size: info.Size()}
	if format != "" && len(format) <= 2048 {
		d.formats[path] = format
	}
	verification := inspectSample(path, &protocol.LogCollection{NginxFormat: d.formats[path]}, &c)
	if verification.MatchedLines == 0 && (source == "process" || source == "application_config") {
		return
	}
	if c.Host == unknownLogHost || verification.MatchedLines == 0 {
		c.Host = accessHost(host)
	}
	c.Verification = &verification
	d.seen[path] = len(d.Candidates)
	d.Candidates = append(d.Candidates, c)
}

// Restore custom templates before resuming an already configured collector.
func PrepareFormats() {
	if discoveredFormats.Load() == nil {
		smartDiscover("/proc", commonConfigs, commonLogs)
	}
}

func smartDiscover(proc string, configs, defaults []string) protocol.LogSourceResult {
	d := inventory{seen: map[string]int{}, formats: map[string]string{}}
	running := processes(proc)
	seen := map[protocol.LogService]bool{}
	for i := range running {
		p := &running[i]
		d.configured(p)
		if !seen[p.LogService] {
			d.Services = append(d.Services, p.LogService)
			seen[p.LogService] = true
		}
	}
	for _, p := range running {
		for _, path := range p.writers {
			d.add(p, path, "process", "", "")
		}
	}
	for _, cfg := range configs {
		kind := "nginx"
		if strings.Contains(cfg, "openresty") {
			kind = "openresty"
		}
		d.configured(&serviceProcess{LogService: protocol.LogService{Service: kind}, args: []string{"-c", cfg}})
	}
	for _, path := range defaults {
		d.add(serviceProcess{}, path, "common_path", "", "")
	}
	discoveredFormats.Store(&d.formats)

	return d.LogSourceResult
}

func (d *inventory) configured(p *serviceProcess) {
	// Read known service files in the process's own filesystem view.
	root := ""
	if p.pid != "" {
		if _, err := os.Stat(p.pid + "/root"); err == nil {
			root = p.pid + "/root"
		}
	}
	read := func(path string) string {
		if !validPath(path) {
			return ""
		}
		return readConfig(root + filepath.Clean(path))
	}
	switch p.Service {
	case "nginx", "openresty":
		prefix := p.option("-p")
		cfg := p.option("-c")
		if cfg == "" {
			cfg = "/etc/nginx/nginx.conf"
			if p.Service == "openresty" {
				cfg = "/usr/local/openresty/nginx/conf/nginx.conf"
			}
			if prefix != "" {
				cfg = "conf/nginx.conf"
			}
		}
		cfg = resolve(resolve(p.cwd, prefix), cfg)
		if prefix == "" {
			prefix = filepath.Dir(cfg)
			if filepath.Base(prefix) == "conf" {
				prefix = filepath.Dir(prefix)
			}
		}
		if !validPath(cfg) {
			return
		}
		d.nginx(*p, root, cfg, prefix)
	case "apache":
		base := p.option("-d")
		if base == "" {
			base = "/etc/apache2"
		}
		cfg := p.option("-f")
		if cfg == "" {
			cfg = "apache2.conf"
			if read(resolve(base, cfg)) == "" {
				base = "/etc/httpd"
				cfg = "conf/httpd.conf"
			}
		}
		files := []string{resolve(base, cfg)}
		for i := 0; i < len(files) && i < maxConfigs; i++ {
			for _, line := range strings.Split(read(files[i]), "\n") {
				fields := strings.Fields(line)
				if len(fields) < 2 {
					continue
				}
				value := strings.Trim(fields[1], "\"'")
				value = strings.ReplaceAll(value, "$"+"{APACHE_LOG_DIR}", "/var/log/apache2")
				switch strings.ToLower(fields[0]) {
				case "serverroot":
					if validPath(value) {
						base = value
					}
				case "customlog", "transferlog", "globallog":
					d.add(*p, resolve(base, value), "apache_config", "", "")
				case "include", "includeoptional":
					if len(files) < maxConfigs {
						for _, path := range configIncludes(root + resolve(base, value)) {
							files = append(files, strings.TrimPrefix(path, root))
						}
					}
				}
			}
		}
	case "tomcat":
		base := p.option("-Dcatalina.base", "-Dcatalina.home")
		dec := xml.NewDecoder(strings.NewReader(read(resolve(base, "conf/server.xml"))))
		for {
			token, err := dec.Token()
			if err != nil {
				break
			}
			tag, ok := token.(xml.StartElement)
			if !ok || tag.Name.Local != "Valve" {
				continue
			}
			attr := map[string]string{"directory": "logs", "prefix": "access_log"}
			for _, a := range tag.Attr {
				attr[a.Name.Local] = a.Value
			}
			if !strings.HasSuffix(attr["className"], "AccessLogValve") {
				continue
			}
			d.dated(*p, root, resolve(base, attr["directory"]), attr["prefix"], attr["suffix"])
		}
	case "node":
		d.add(*p, p.option("--access-log", "--access-log-file", "--log-file"), "application_config", "", "")
		for _, file := range []string{"config.json", "logging.json"} {
			var config struct {
				AccessLog     string
				AccessLogPath string
				Port          uint16
			}
			if json.Unmarshal([]byte(read(resolve(p.cwd, file))), &config) == nil {
				if p.Port == 0 {
					p.Port = int(config.Port)
				}
				for _, path := range []string{config.AccessLog, config.AccessLogPath} {
					d.add(*p, path, "application_config", "", "")
				}
			}
		}
	case "java", "spring_boot":
		cfg := p.option("--spring.config.location", "-Dspring.config.location")
		names := []string{"application.yaml", "application.yml", "application.properties", "config/application.yaml", "config/application.yml", "config/application.properties"}
		if cfg != "" {
			names = []string{strings.TrimPrefix(cfg, "file:")}
		}
		options := map[string]string{}
		for _, name := range names {
			springOptions(read(resolve(p.cwd, name)), options)
		}
		if len(options) > 0 {
			p.Service = "spring_boot"
		}
		option := func(key, def string) string {
			if value := p.option("--"+key, "-D"+key); value != "" {
				return value
			}
			if options[key] != "" {
				return options[key]
			}
			return def
		}
		if p.Port == 0 {
			n, _ := strconv.ParseUint(option("server.port", ""), 10, 16)
			p.Port = int(n)
		}
		d.add(*p, option("logging.file.name", ""), "application_config", "", "")
		if option("server.tomcat.accesslog.enabled", "") == "true" {
			base := option("server.tomcat.basedir", p.cwd)
			d.dated(*p, root, resolve(base, option("server.tomcat.accesslog.directory", "logs")), option("server.tomcat.accesslog.prefix", "access_log"), option("server.tomcat.accesslog.suffix", ".log"))
		}
	}
}

func (d *inventory) dated(p serviceProcess, root, dir, prefix, suffix string) {
	if !validPath(dir) || prefix == "" || strings.ContainsAny(prefix+suffix, "/*?[$") {
		return
	}
	files := configIncludes(root + filepath.Join(dir, prefix+"*"+suffix))
	sort.Sort(sort.Reverse(sort.StringSlice(files)))
	for _, file := range files {
		if logName.MatchString(file) || (suffix != "" && strings.HasSuffix(file, suffix)) {
			d.add(p, strings.TrimPrefix(file, root), "tomcat_config", "", "")
			return
		}
	}
}

// Only consume literal scalar settings. No YAML tags, interpolation or imports.
func springOptions(body string, options map[string]string) {
	type level struct {
		indent int
		key    string
	}
	var stack []level
	for _, row := range strings.Split(body, "\n") {
		line := strings.TrimSpace(row)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		indent := len(row) - len(strings.TrimLeft(row, " "))
		for len(stack) > 0 && stack[len(stack)-1].indent >= indent {
			stack = stack[:len(stack)-1]
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			k, v, ok = strings.Cut(line, ":")
		}
		if !ok || len(stack) > 6 || len(k) > 80 {
			continue
		}
		k = strings.TrimSpace(k)
		if len(stack) > 0 {
			k = stack[len(stack)-1].key + "." + k
		}
		v, _, _ = strings.Cut(v, " #")
		v = strings.TrimSpace(v)
		if v == "" {
			stack = append(stack, level{indent, k})
			continue
		}
		if k == "server.port" || k == "logging.file.name" || strings.HasPrefix(k, "server.tomcat.") {
			options[k] = strings.Trim(v, "\"'")
		}
	}
}
