package protocol

import "testing"

func TestNetworkQuality(t *testing.T) {
	q := NetworkQuality("192.0.2.1", "203.0.113.1, 192.0.2.2", "", "kube-probe/1")
	if q.Family != "probe" || len(q.Forwarded) != 2 || q.Invalid {
		t.Fatal("missing chain")
	}
	bad := NetworkQuality("192.0.2.1", "not an address, 192.0.2.2", "203.0.113.2", "custom private text")
	if !bad.Invalid || bad.Forwarded != nil || bad.Family != "other" {
		t.Fatal("must reject the whole chain")
	}
	if NetworkQuality("not an address", "", "", "") != nil {
		t.Fatal("invalid peer")
	}
	for name, want := range map[string]string{"Java/17": "service", "Mozilla/5": "browser", "cron/1": "scheduled", "": "absent"} {
		if ClientFamily(name) != want {
			t.Fatal(name)
		}
	}
}

func TestOculaHealthCheck(t *testing.T) {
	if ClientFamily("Ocula-HealthCheck/1.0") != "probe" {
		t.Fatal("availability checks on shared business paths need a probe label")
	}
}
