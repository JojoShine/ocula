package detector

import (
	"testing"
	"time"
)

func TestBehaviorFingerprints(t *testing.T) {
	ConfigureBehaviorKey("test-only")
	defer ConfigureBehaviorKey("")
	ex := HTTPExchange{Host: "fixture.example", Method: "GET", RawPath: "/users", ResponseBody: `["19900000000","19900000000",19900010000,"a@b.com"]`, RequestBody: `"19900020000"`}
	a := BuildEvent(ex)
	ex.OccurredAt = time.Now()
	b := BuildEvent(ex)
	if len(a.ResponseValueHashes) != 2 || len(a.ResponseValueHashes[0]) != 32 || len(a.TrafficFingerprint) != 32 || a.TrafficFingerprint != b.TrafficFingerprint {
		t.Fatal("unexpected response or exchange identity")
	}
	ex.RawQuery = "page=2"
	c := BuildEvent(ex)
	if c.TrafficFingerprint == a.TrafficFingerprint || c.ResponseValueHashes[0] != a.ResponseValueHashes[0] {
		t.Fatal("query must only affect exchange")
	}
	ConfigureBehaviorKey("rotated")
	if BuildEvent(ex).ResponseValueHashes[0] == a.ResponseValueHashes[0] {
		t.Fatal("hash must use agent key")
	}
}
