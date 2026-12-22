package guard

import (
	"strings"
	"testing"
)

func fixture() (config, policy) {
	return config{"site.test", []string{"9.9.9.0/24", "2001:4860::1"}, true},
		policy{"site.test", strings.Repeat("a", 64), []block{{"8.8.4.4", "both", 1070}, {"2001:4860:4860::8888", "nginx", 1010}}}
}

func TestLeases(t *testing.T) {
	cfg, data := fixture()
	p, err := cfg.prepare(data, 1000)
	if err != nil || !p.complete || len(p.markers) != 4 || !p.markers["8.8.4.4.102"] || !p.markers["2001:4860:4860::8888.100"] {
		t.Fatal(p, err)
	}
	batch, err := p.batch("shop")
	if err != nil || batch != "flush set inet ocula_shop deny4\nadd element inet ocula_shop deny4 { 8.8.4.4 timeout 30s }\nflush set inet ocula_shop deny6\n" {
		t.Fatal(batch, err)
	}
	p, _ = cfg.prepare(data, 1069)
	if len(p.sets[0]) != 1 || p.sets[0][0] != "8.8.4.4 timeout 1s" {
		t.Fatal(p)
	}
	p, _ = cfg.prepare(data, 1070)
	if len(p.markers) != 0 || len(p.sets[0]) != 0 {
		t.Fatal(p)
	}
	if _, err := p.batch("shop;other"); err == nil {
		t.Fatal("unsafe profile")
	}
}

func TestRejectUnsafeDecisions(t *testing.T) {
	cfg, data := fixture()
	data.Blocks = data.Blocks[:1]
	for _, v := range []string{"9.9.9.1", "2001:4860::1", "127.0.0.1", "172.20.0.1", "::ffff:8.8.4.4", "ff02::1", "198.18.1.1", "100.64.1.1", "192.0.2.1"} {
		data.Blocks[0].IP = v
		p, err := cfg.prepare(data, 1000)
		if err != nil || p.complete || len(p.markers)+len(p.sets[0])+len(p.sets[1]) > 0 {
			t.Fatal(v, p, err)
		}
	}
	for _, v := range []string{"8.8.4.4/32", "../x", "8.8.4.4;", "fe80::1%lo"} {
		data.Blocks[0].IP = v
		if _, err := cfg.prepare(data, 1000); err == nil {
			t.Fatal(v)
		}
	}
	cfg, data = fixture()
	cfg.Firewall = false
	if p, err := cfg.prepare(data, 1000); err != nil || p.complete || len(p.sets[0]) != 0 {
		t.Fatal(p, err)
	}
	data.Host = "other.test"
	if _, err := cfg.prepare(data, 1000); err == nil {
		t.Fatal("site mismatch")
	}
}
