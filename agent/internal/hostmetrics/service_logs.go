//go:build unix

package hostmetrics

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"time"
)

type serviceSampler struct {
	buffer     LogBuffer
	root, base string
	client     *http.Client
	nginx      logCursor
	since      int64
	history    []serviceSample
}
type serviceSample struct {
	at   time.Time
	data ServiceLogs
}

func NewServiceLogs(nginx, docker bool, buffer LogBuffer) func() *ServiceLogs {
	if runtime.GOOS != "linux" {
		return nil
	}
	s := newServiceSampler(docker)
	s.buffer = buffer
	var next time.Time
	var last *ServiceLogs
	return func() *ServiceLogs {
		now := time.Now()
		if !now.Before(next) {
			last = s.sample(now, nginx, docker)
			next = now.Add(30 * time.Second)
		}
		return last
	}
}

func newServiceSampler(docker bool) *serviceSampler {
	s := serviceSampler{root: "/", base: "http://docker"}
	if docker {
		tr := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", "/var/run/docker.sock")
		}, IdleConnTimeout: 5 * time.Second}
		s.client = &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	return &s
}

var nginxEvents = map[string]*regexp.Regexp{
	"nginxTimeout": regexp.MustCompile("upstream timed out"),
	"nginxRefused": regexp.MustCompile("connect[(][)] failed .*Connection refused.*while connecting to upstream|no live upstreams"),
	"nginxBroken":  regexp.MustCompile("upstream (?:prematurely closed connection|sent (?:invalid|too big) header)|recv[(][)] failed .*while reading .*upstream"),
}
var dockerEvents = map[string]*regexp.Regexp{
	"dockerCrash":  regexp.MustCompile("(?i)(?:^|[^a-z])(?:panic: |fatal error: |uncaughtException:|Unhandled exception[.: ]|APPLICATION FAILED TO START|Traceback [(]most recent call last[)]:)"),
	"dockerMemory": regexp.MustCompile("(?i)java[.]lang[.]OutOfMemoryError|heap out of memory|runtime: out of memory|Allowed memory size of [0-9]+ bytes exhausted"),
	"dockerDB":     regexp.MustCompile("(?i)SQLSTATE(?: |\\[|\\()?(?:08[0-9A-Z]{3}|53300)|too many connections|could not connect to server:|Communications link failure|remaining connection slots are reserved"),
}

func (s *serviceSampler) sample(now time.Time, nginx, docker bool) *ServiceLogs {
	cur := ServiceLogs{}
	if nginx {
		if data, source := s.nginx.read(s.root, "var/log/nginx/error.log", "usr/local/nginx/logs/error.log"); source != 0 {
			cur.Nginx = map[string]int{"nginxTimeout": 0, "nginxRefused": 0, "nginxBroken": 0}
			for _, line := range bytes.Split(data, []byte{'\n'}) {
				msg, _, _ := bytes.Cut(line, []byte(", client:"))
				for key, re := range nginxEvents {
					if re.Match(msg) {
						cur.Nginx[key]++
					}
				}
			}
			for key, n := range cur.Nginx {
				s.buffer.capture(now, key, data, nginxEvents[key], "/"+s.nginx.name, nil, n)
			}
		}
	}
	if docker && s.since > 0 && now.Unix() > s.since {
		s.dockerLogs(&cur, now)
	}
	s.since = now.Unix()
	for len(s.history) > 0 && now.Sub(s.history[0].at) >= 5*time.Minute {
		s.history = s.history[1:]
	}
	s.history = append(s.history, serviceSample{now, cur})
	totals := ServiceLogs{Read: cur.Read, Total: cur.Total}
	if cur.Nginx != nil {
		totals.Nginx = map[string]int{}
	}
	if cur.Docker != nil {
		totals.Docker = map[string]int{}
	}
	for _, sample := range s.history {
		if totals.Nginx != nil {
			for k, v := range sample.data.Nginx {
				totals.Nginx[k] += v
			}
		}
		if totals.Docker != nil {
			for k, v := range sample.data.Docker {
				totals.Docker[k] += v
			}
			for _, name := range sample.data.Containers {
				if len(totals.Containers) < 8 && !slices.Contains(totals.Containers, name) {
					totals.Containers = append(totals.Containers, name)
				}
			}
		}
	}
	return &totals
}

// Only GET the running container list and bounded stdout/stderr from the local socket.
func (s *serviceSampler) get(ctx context.Context, path string, limit int64) []byte {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.base+"/v1.44/containers/"+path, nil)
	if err != nil {
		return nil
	}
	res, err := s.client.Do(req)
	if err != nil {
		return nil
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil
	}
	data, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if err != nil || int64(len(data)) > limit {
		return nil
	}
	return data
}

var containerID = regexp.MustCompile("^[a-f0-9]{64}$")
var containerName = regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9_.-]{0,95}$")

type logContainer struct {
	ID    string
	Names []string
	Ports []struct {
		Type       string
		PublicPort int
	}
}

func (c logContainer) ports() []int {
	var ports []int
	for _, p := range c.Ports {
		if p.Type == "tcp" && p.PublicPort > 0 && p.PublicPort <= 65535 && len(ports) < 16 {
			ports = append(ports, p.PublicPort)
		}
	}
	return ports
}

func (s *serviceSampler) dockerLogs(out *ServiceLogs, now time.Time) {
	end := now.Unix()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	var list []logContainer
	if json.Unmarshal(s.get(ctx, "json", 2<<20), &list) != nil || list == nil {
		return
	}
	out.Total = len(list)
	out.Docker = map[string]int{"dockerCrash": 0, "dockerMemory": 0, "dockerDB": 0}
	for _, c := range list[:min(64, len(list))] {
		if !containerID.MatchString(c.ID) || ctx.Err() != nil {
			continue
		}
		data := s.get(ctx, fmt.Sprintf("%s/logs?stdout=1&stderr=1&tail=200&since=%d&until=%d.999999999", c.ID, s.since, end-1), 64<<10)
		if data == nil {
			continue
		}
		out.Read++
		if decoded := dockerText(data); decoded != nil {
			data = decoded
		}
		name := c.ID[:12]
		if len(c.Names) > 0 && containerName.MatchString(strings.TrimPrefix(c.Names[0], "/")) {
			name = strings.TrimPrefix(c.Names[0], "/")
		}
		hit := false
		for key, re := range dockerEvents {
			n := len(re.FindAllIndex(data, -1))
			out.Docker[key] += n
			if n > 0 {
				s.buffer.capture(now, key, data, re, name, c.ports(), n)
			}
			hit = hit || n > 0
		}
		if hit && len(c.Names) > 0 {
			name := strings.TrimPrefix(c.Names[0], "/")
			if containerName.MatchString(name) {
				out.Containers = append(out.Containers, name)
			}
		}
	}
}
