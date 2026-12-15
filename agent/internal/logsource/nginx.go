package logsource

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unicode"

	"ocula/agent/internal/protocol"
)

const (
	maxCandidates = 40
	maxConfigs    = 48
	maxConfigSize = 256 * 1024
)

func discover(configs, defaults []string) []protocol.LogSourceCandidate {
	var candidates []protocol.LogSourceCandidate
	seen := make(map[string]bool)
	add := func(path, source string) {
		path = filepath.Clean(path)
		if len(candidates) >= maxCandidates || seen[path] || !validPath(path) {
			return
		}
		if info, err := os.Stat(path); err == nil && info.Mode().IsRegular() {
			seen[path] = true
			candidates = append(candidates, protocol.LogSourceCandidate{
				Path: path, Source: source, ModifiedAt: info.ModTime().UTC().Format(time.RFC3339),
			})
		}
	}

	visitNginxConfigs(configs, func(prefix string, tokens []string) {
		if len(tokens) >= 2 && tokens[0] == "access_log" && tokens[1] != "off" &&
			!strings.HasPrefix(tokens[1], "syslog:") && !strings.Contains(tokens[1], "$") {
			add(resolve(prefix, tokens[1]), "nginx_config")
		}
	})
	for _, path := range defaults {
		add(path, "common_path")
	}
	return candidates
}

func configuredLogFormat(path string) string {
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
			parts := tokens[2:]
			if strings.HasPrefix(parts[0], "escape=") {
				parts = parts[1:]
			}
			formats[tokens[1]] = strings.Join(parts, "")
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
	visited := make(map[string]bool)
	for _, config := range configs {
		configRoot := filepath.Dir(config)
		prefix := configRoot
		if filepath.Base(prefix) == "conf" {
			prefix = filepath.Dir(prefix)
		}
		pending := []string{config}
		for len(pending) > 0 && len(visited) < maxConfigs {
			current := pending[0]
			pending = pending[1:]
			if visited[current] {
				continue
			}
			visited[current] = true
			nginxDirectives(readConfig(current), func(tokens []string) {
				if len(tokens) >= 2 && tokens[0] == "include" && !strings.Contains(tokens[1], "$") && len(pending) < maxConfigs {
					includes := configIncludes(resolve(configRoot, tokens[1]))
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
			if char == ';' {
				visit(tokens)
			}
			tokens = nil
		case unicode.IsSpace(char):
			flush()
		default:
			token.WriteRune(char)
		}
	}
}
