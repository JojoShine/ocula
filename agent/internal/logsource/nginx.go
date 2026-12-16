package logsource

import (
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"unicode"

	"ocula/agent/internal/protocol"
)

const (
	maxCandidates = 40
	maxConfigs    = 48
	maxConfigSize = 256 * 1024
)

func discover(configs, defaults []string) []protocol.LogSourceCandidate {
	return smartDiscover("", configs, defaults).Candidates
}

func configuredLogFormat(path string) string {
	if formats := discoveredFormats.Load(); formats != nil {
		if format := (*formats)[path]; format != "" {
			return format
		}
	}
	return nginxLogFormat(commonConfigs, path)
}

func nginxLogFormat(configs []string, path string) string {
	formats := make(map[string]string)
	var name string
	conflict := false
	visitNginxConfigs(configs, func(prefix string, tokens []string) {
		if len(tokens) < 3 {
			return
		}
		switch tokens[0] {
		case "log_format":
			formats[tokens[1]] = formatText(tokens[2:])
		case "access_log":
			if resolve(prefix, tokens[1]) == filepath.Clean(path) {
				conflict = conflict || (name != "" && name != tokens[2])
				name = tokens[2]
			}
		}
	})
	if conflict || name == "combined" {
		return ""
	}
	return formats[name]
}

func visitNginxConfigs(configs []string, visit func(prefix string, tokens []string)) {
	visitConfigs(configs, "", visit)
}

func formatText(parts []string) string {
	if len(parts) > 0 && strings.HasPrefix(parts[0], "escape=") {
		parts = parts[1:]
	}
	return strings.Join(parts, "")
}

func visitConfigs(configs []string, root string, visit func(prefix string, tokens []string)) {
	visited := make(map[string]bool)
	for _, config := range configs {
		configRoot := filepath.Dir(config)
		prefix := configRoot
		if filepath.Base(prefix) == "conf" {
			prefix = filepath.Dir(prefix)
		}
		pending := []string{root + config}
		for len(pending) > 0 && len(visited) < maxConfigs {
			current := pending[0]
			pending = pending[1:]
			if visited[current] {
				continue
			}
			visited[current] = true
			visit(prefix, []string{"file_start"})
			nginxDirectives(readConfig(current), func(tokens []string) {
				if len(tokens) >= 2 && tokens[0] == "include" && !strings.Contains(tokens[1], "$") && len(pending) < maxConfigs {
					includes := configIncludes(root + resolve(configRoot, tokens[1]))
					pending = append(pending, includes[:min(len(includes), maxConfigs-len(pending))]...)
				}
				visit(prefix, tokens)
			})
		}
	}
}

func resolve(root, path string) string {
	if filepath.IsAbs(path) {
		return filepath.Clean(path)
	}
	return filepath.Join(root, path)
}

func readConfig(path string) string {
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return ""
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxConfigSize {
		return ""
	}
	body, err := io.ReadAll(io.LimitReader(file, maxConfigSize+1))
	if err != nil || len(body) > maxConfigSize {
		return ""
	}
	return string(body)
}

func configIncludes(path string) []string {
	if !strings.ContainsAny(path, "*?[") {
		return []string{path}
	}
	dir, pattern := filepath.Dir(path), filepath.Base(path)
	if strings.ContainsAny(dir, "*?[") {
		return nil
	}
	file, err := os.OpenFile(dir, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil
	}
	defer file.Close()
	names, _ := file.Readdirnames(128)
	var result []string
	for _, name := range names {
		if matched, _ := filepath.Match(pattern, name); matched {
			result = append(result, filepath.Join(dir, name))
		}
	}
	return result
}

// nginxDirectives visits complete directives without treating comments or quoted
// spaces and delimiters as syntax.
func nginxDirectives(config string, visit func([]string)) {
	var (
		tokens           []string
		token            strings.Builder
		quote            rune
		escaped, comment bool
	)
	flush := func() {
		if token.Len() > 0 {
			tokens = append(tokens, token.String())
			token.Reset()
		}
	}
	for _, char := range config {
		switch {
		case comment:
			comment = char != '\n'
		case escaped:
			token.WriteRune(char)
			escaped = false
		case char == '\\':
			escaped = true
		case quote != 0:
			if char == quote {
				quote = 0
			} else {
				token.WriteRune(char)
			}
		case char == '\'' || char == '"':
			quote = char
		case char == '#':
			flush()
			comment = true
		case char == ';' || char == '{' || char == '}':
			flush()
			switch char {
			case ';':
				visit(tokens)
			case '{':
				block := ""
				if len(tokens) > 0 {
					block = tokens[0]
				}
				visit([]string{"{", block})
			case '}':
				visit([]string{"}"})
			}
			tokens = nil
		case unicode.IsSpace(char):
			flush()
		default:
			token.WriteRune(char)
		}
	}
}

// Keep the virtual host with the log directive even when listen or server_name
// comes later in the same server block. Ambiguous hostnames stay unset.
func (d *inventory) nginx(p serviceProcess, root, cfg, prefix string) {
	type virtualHost struct {
		name             string
		port             int
		named, listening bool
	}
	type directive struct {
		path, format string
		site         *virtualHost
	}
	var logs []directive
	formats := make(map[string]string)
	var site *virtualHost
	depth := 0
	visitConfigs([]string{cfg}, root, func(_ string, tokens []string) {
		if len(tokens) == 0 {
			return
		}
		switch tokens[0] {
		case "file_start":
			site = nil
			depth = 0
		case "{":
			if tokens[1] == "server" {
				site = &virtualHost{}
				depth = 1
			} else if site != nil {
				depth++
			}
		case "}":
			if site != nil {
				depth--
				if depth == 0 {
					site = nil
				}
			}
		case "server_name":
			if site != nil {
				if !site.named && len(tokens) == 2 {
					site.name = accessHost(tokens[1])
				} else {
					site.name = ""
				}
				site.named = true
			}
		case "listen":
			if site != nil && len(tokens) >= 2 {
				value := tokens[1]
				n, err := strconv.ParseUint(value[strings.LastIndexByte(value, ':')+1:], 10, 16)
				if err != nil || (site.listening && site.port != int(n)) {
					site.port = 0
				} else {
					site.port = int(n)
				}
				site.listening = true
			}
		case "log_format":
			if len(tokens) > 2 {
				formats[tokens[1]] = formatText(tokens[2:])
			}
		case "access_log":
			if len(tokens) < 2 || tokens[1] == "off" || strings.HasPrefix(tokens[1], "syslog:") || strings.Contains(tokens[1], "$") || len(logs) >= maxCandidates {
				return
			}
			log := directive{path: resolve(prefix, tokens[1]), site: site}
			if len(tokens) > 2 {
				log.format = tokens[2]
			}
			logs = append(logs, log)
		}
	})
	for _, log := range logs {
		proc := p
		name := ""
		if log.site != nil {
			name = log.site.name
			if log.site.port != 0 {
				proc.Port = log.site.port
			}
		}
		d.add(proc, log.path, "nginx_config", formats[log.format], name)
	}
}
