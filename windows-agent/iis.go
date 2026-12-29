package main

import (
	"bufio"
	"errors"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

type source struct {
	Path       string `json:"path"`
	Host       string `json:"host"`
	StartAtEnd bool   `json:"startAtEnd"`
}
type probe struct {
	ID, Action, Path string
	Source           source
}

var logFile = regexp.MustCompile(`(?i)^u_ex[0-9]{6,12}(_[0-9]+)?[.]log$`)
var method = regexp.MustCompile(`^[A-Z]{2,16}$`)
var publicPart = regexp.MustCompile(`^[a-zA-Z0-9._~-]{1,64}$`)
var numeric = regexp.MustCompile(`^[0-9]+$`)
var authority = regexp.MustCompile(`^([A-Za-z0-9-]{1,63}[.])+[a-zA-Z][a-zA-Z0-9-]{0,62}$`)

func validHost(h string) bool {
	if len(h) > 253 {
		return false
	}
	if strings.Contains(h, ":") && net.ParseIP(h) == nil {
		host, port, err := net.SplitHostPort(h)
		n, e := strconv.ParseUint(port, 10, 16)
		if err != nil || e != nil || n == 0 {
			return false
		}
		h = host
	}
	if ip := net.ParseIP(h); ip != nil {
		return !ip.IsLoopback() && !ip.IsUnspecified()
	}
	if !authority.MatchString(h) || strings.HasSuffix(strings.ToLower(h), ".localhost") {
		return false
	}
	for _, s := range strings.Split(h, ".") {
		if s[0] == '-' || s[len(s)-1] == '-' {
			return false
		}
	}
	return true
}

func accessPath(path string) string {
	path, _, _ = strings.Cut(path, "?")
	path, _, _ = strings.Cut(path, "#")
	if !strings.HasPrefix(path, "/") || len(path) > 1024 {
		return ""
	}
	parts := strings.Split(path, "/")
	for i, v := range parts {
		if v == "" {
			continue
		}
		if numeric.MatchString(v) {
			parts[i] = "{id}"
		} else if !publicPart.MatchString(v) || len(v) >= 20 || strings.Count(v, ".") >= 2 {
			parts[i] = "{redacted}"
		}
	}
	return strings.Join(parts, "/")
}

// Parse #Fields for each file. No query, user, cookies, or request body.
func parseRow(fields []string, line, host string) object {
	cells := strings.Fields(line)
	if len(cells) != len(fields) {
		return nil
	}
	get := func(k string) string {
		i := slices.Index(fields, k)
		if i < 0 || cells[i] == "-" {
			return ""
		}
		return cells[i]
	}
	if host == "" {
		host = get("cs-host")
	}
	path := accessPath(get("cs-uri-stem"))
	verb := get("cs-method")
	status, err := strconv.Atoi(get("sc-status"))
	if err != nil || status < 100 || status > 599 || !validHost(host) || !method.MatchString(verb) || path == "" {
		return nil
	}
	t, err := time.Parse("2006-01-02 15:04:05", get("date")+" "+get("time"))
	if err != nil {
		return nil
	}
	event := object{"occurredAt": t.Format(time.RFC3339), "host": host, "method": verb, "statusCode": status, "normalizedPath": path, "rawPath": path, "authType": "none"}
	if size, e := strconv.ParseUint(get("sc-bytes"), 10, 53); e == nil {
		event["responseBytes"] = size
	}
	if ip := net.ParseIP(get("c-ip")); ip != nil {
		event["quality"] = object{"family": "absent", "peerIp": ip.String()}
	}
	return event
}

// Only local aliases configured by the administrator may resolve to a directory.
func (a *agent) site(path string) (*os.Root, []string, error) {
	name, ok := strings.CutPrefix(path, "/iis/")
	dir := a.cfg.IIS[name]
	if !ok || dir == "" {
		return nil, nil, errors.New("unknown IIS site")
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, nil, err
	}
	d, err := root.Open(".")
	if err != nil {
		root.Close()
		return nil, nil, err
	}
	defer d.Close()
	list, err := d.ReadDir(8192)
	if err != nil && err != io.EOF || len(list) == 8192 {
		root.Close()
		return nil, nil, errors.New("cannot enumerate IIS directory or too many files")
	}
	var names []string
	for _, entry := range list {
		if entry.Type().IsRegular() && logFile.MatchString(entry.Name()) {
			names = append(names, entry.Name())
		}
	}
	slices.Sort(names)
	if len(names) == 0 {
		root.Close()
		return nil, nil, os.ErrNotExist
	}
	return root, names, nil
}

func header(f *os.File) []string {
	sc := bufio.NewScanner(io.LimitReader(f, 65536))
	for sc.Scan() {
		if line, ok := strings.CutPrefix(sc.Text(), "#Fields:"); ok {
			return strings.Fields(line)
		}
	}
	return nil
}

func (a *agent) verify(src source) (object, time.Time) {
	v := object{"status": "unreadable", "sampledLines": 0, "matchedLines": 0}
	root, names, err := a.site(src.Path)
	if err != nil {
		if os.IsNotExist(err) {
			v["status"] = "missing"
		}
		return v, time.Time{}
	}
	defer root.Close()
	f, err := root.Open(names[len(names)-1])
	if err != nil {
		return v, time.Time{}
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return v, time.Time{}
	}
	fields := header(f)
	offset := max(int64(0), info.Size()-65536)
	data, err := io.ReadAll(io.NewSectionReader(f, offset, 65536))
	if err != nil {
		return v, time.Time{}
	}
	lines := strings.Split(string(data), "\n")
	if offset > 0 {
		lines = lines[1:]
	}
	n, m := 0, 0
	for _, line := range lines {
		if after, ok := strings.CutPrefix(line, "#Fields:"); ok {
			fields = strings.Fields(after)
		}
		if strings.HasPrefix(line, "#") || strings.TrimSpace(line) == "" {
			continue
		}
		n++
		if parseRow(fields, line, src.Host) != nil {
			m++
		}
		if n >= 20 {
			break
		}
	}
	v["sampledLines"], v["matchedLines"] = n, m
	switch {
	case n == 0:
		v["status"] = "empty"
	case m == 0:
		v["status"] = "unsupported"
	case m < n:
		v["status"] = "mixed"
	default:
		v["status"] = "verified"
		v["format"] = "iis"
	}
	return v, info.ModTime().UTC()
}

func (a *agent) inspect(task probe) object {
	r := object{"action": task.Action, "id": task.ID}
	if task.Action == "verify" {
		task.Source.Path = task.Path
		v, _ := a.verify(task.Source)
		r["verification"] = v
		return r
	}
	files := []object{}
	for name := range a.cfg.IIS {
		path := "/iis/" + name
		v, at := a.verify(source{Path: path})
		files = append(files, object{"path": path, "source": "application_config", "service": "iis", "modifiedAt": at.Format(time.RFC3339), "verification": v})
	}
	r["candidates"] = files
	r["services"] = []object{{"service": "iis"}}
	return r
}

// Only include standard, local IIS directories. Retain explicit aliases and
// require normal source verification before a discovered site can be tailed.
func discoverIIS(root string, sites map[string]string) map[string]string {
	if sites == nil {
		sites = map[string]string{}
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		log.Print("IIS discovery directory unavailable")
		return sites
	}
	for _, e := range entries {
		if len(sites) >= 8 {
			break
		}
		name := strings.ToUpper(e.Name())
		if !e.IsDir() || e.Type()&os.ModeSymlink != 0 || !strings.HasPrefix(name, "W3SVC") || !numeric.MatchString(name[5:]) || len(name) > 16 {
			continue
		}
		path := filepath.Join(root, e.Name())
		exists := false
		for alias, dir := range sites {
			if strings.EqualFold(alias, name) || strings.EqualFold(filepath.Clean(dir), path) {
				exists = true
				break
			}
		}
		if !exists {
			sites[name] = path
		}
	}
	return sites
}
