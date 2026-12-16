package logsource

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

const httpLine = "{\"time\":\"2026-12-16T00:00:00Z\",\"host\":\"orders.example.test\",\"request\":\"GET /private?key=secret HTTP/1.1\",\"status\":200}\n"

func TestServiceDiscovery(t *testing.T) {
	root := t.TempDir()
	proc := root + "/proc"
	service := func(pid, name, args string) {
		writeFixture(t, proc+"/"+pid+"/comm", name+"\n")
		writeFixture(t, proc+"/"+pid+"/cmdline", name+"\x00"+args+"\x00")
		if err := os.Symlink(root, proc+"/"+pid+"/cwd"); err != nil {
			t.Fatal(err)
		}
	}
	service("1", "node", "--token=secret")
	writeFixture(t, proc+"/1/net/tcp", "0: 00000000:1F90 00000000:0000 0A 0:0 0:0 0 0 0 333\n")
	for i, path := range []string{"socket:[333]", root + "/shop/access.log", root + "/shop/error.log", root + "/shop/mysql.log", root + "/shop/denied.log"} {
		fd := string(rune('1' + i))
		writeFixture(t, proc+"/1/fdinfo/"+fd, "flags:\t0102001\n")
		if err := os.MkdirAll(proc+"/1/fd", 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(path, proc+"/1/fd/"+fd); err != nil {
			t.Fatal(err)
		}
		if i > 0 {
			writeFixture(t, path, httpLine)
		}
	}
	writeFixture(t, proc+"/1/fdinfo/5", "flags:\t0100000\n")
	service("2", "java", "-jar\x00orders.jar\x00--logging.file.name="+root+"/orders.log\x00--server.port=9090")
	service("3", "httpd", "-f\x00"+root+"/apache.conf")
	writeFixture(t, root+"/apache.conf", "CustomLog \""+root+"/apache.log\" combined\n")
	service("4", "java", "-Dcatalina.base="+root)
	writeFixture(t, root+"/conf/server.xml", "<Server><Valve className=\"org.apache.catalina.valves.AccessLogValve\" directory=\"logs\" prefix=\"web_\" suffix=\".txt\"/></Server>")
	service("5", "openresty", "-c\x00"+root+"/custom.conf")
	writeFixture(t, root+"/custom.conf", "http { access_log "+root+"/web.log combined; }")
	service("6", "postgres", "--access-log="+root+"/ignore.log")
	for _, name := range []string{"web.log", "apache.log", "logs/web_2026-12-16.txt", "orders.log", "ignore.log", "unrelated.log"} {
		writeFixture(t, root+"/"+name, httpLine)
	}
	got := smartDiscover(proc, nil, nil)
	if len(got.Candidates) != 5 {
		t.Fatalf("candidates: %+v", got)
	}
	for _, c := range got.Candidates {
		if c.Verification == nil || c.Verification.Status != "verified" || c.Host != "orders.example.test" {
			t.Fatalf("bad evidence %+v", c)
		}
		if c.Service == "node" && (!c.Writing || c.Port != 8080) {
			t.Fatalf("writer %+v", c)
		}
	}
	data, err := json.Marshal(got)
	if err != nil || strings.Contains(string(data), "secret") || strings.Contains(string(data), "private") || strings.Contains(string(data), "mysql") {
		t.Fatal("unexpected metadata")
	}
}

func TestMountedAccessDiscovery(t *testing.T) {
	root := t.TempDir()
	pid := root + "/proc/1"
	writeFixture(t, pid+"/comm", "nginx")
	writeFixture(t, pid+"/cmdline", "nginx\x00-c\x00/etc/nginx/nginx.conf")
	writeFixture(t, pid+"/mountinfo", "12 4 0:1 "+root+"/data /var/log/nginx rw - ext4 /dev/demo rw\n")
	writeFixture(t, pid+"/root/etc/nginx/nginx.conf", "access_log /var/log/nginx/shop.log combined;")
	writeFixture(t, root+"/data/shop.log", httpLine)
	if err := os.MkdirAll(pid+"/root/var/log/nginx", 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(root+"/data/shop.log", pid+"/root/var/log/nginx/shop.log"); err != nil {
		t.Fatal(err)
	}
	got := smartDiscover(root+"/proc", nil, nil)
	if len(got.Candidates) != 1 || !got.Candidates[0].Mounted || got.Candidates[0].Path != root+"/data/shop.log" {
		t.Fatalf("mounted: %+v", got)
	}
}

func TestNginxVirtualHostsAndTemplates(t *testing.T) {
	root := t.TempDir()
	cfg := root + "/nginx.conf"
	writeFixture(t, cfg, "http { log_format api '$time_iso8601 $request_method $uri $status'; server { access_log "+root+"/a.log api; server_name app.example.test; listen 8082; } server { server_name other.example.test; access_log "+root+"/b.log; } }")
	writeFixture(t, root+"/a.log", "2026-12-16T10:00:00Z GET /app 200\n")
	writeFixture(t, root+"/b.log", "")
	result := smartDiscover(root+"/proc", []string{cfg}, nil)
	if len(result.Candidates) != 2 || result.Candidates[0].Host != "app.example.test" || result.Candidates[0].Port != 8082 || result.Candidates[1].Host != "other.example.test" || verify(root+"/a.log").Status != "verified" {
		t.Fatalf("virtual hosts %+v", result)
	}
}

func TestSpringYamlAccessConfiguration(t *testing.T) {
	root := t.TempDir()
	pid := root + "/proc/1"
	writeFixture(t, pid+"/comm", "java")
	writeFixture(t, pid+"/cmdline", "java\x00-jar\x00service.jar")
	if err := os.Symlink(root, pid+"/cwd"); err != nil {
		t.Fatal(err)
	}
	writeFixture(t, root+"/application.yml", "server:\n  port: 8091\n  tomcat:\n    accesslog:\n      enabled: true\n      directory: http\n      prefix: web\n")
	writeFixture(t, root+"/http/web.2026-12-16.log", httpLine)
	r := smartDiscover(root+"/proc", nil, nil)
	if len(r.Candidates) != 1 || r.Candidates[0].Service != "spring_boot" || r.Candidates[0].Port != 8091 {
		t.Fatalf("spring %+v", r)
	}
}
