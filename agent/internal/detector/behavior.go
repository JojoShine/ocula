package detector

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"time"

	"ocula/agent/internal/protocol"
)

var behaviorKey []byte

// ConfigureBehaviorKey runs once before capture starts. Never send the key with telemetry.

func ConfigureBehaviorKey(token string) {
	behaviorKey = nil
	if token != "" {
		mac := hmac.New(sha256.New, []byte(token))
		mac.Write([]byte("ocula/behavior/v1"))
		behaviorKey = mac.Sum(nil)
	}
}

type responseStats struct {
	occurred   time.Time
	phones     map[string]struct{}
	hashes     map[string]struct{}
	incomplete bool
}

func (s *responseStats) mask(kind, raw string) string {
	if s != nil && behaviorKey != nil && SensitiveLevelMap[kind] != protocol.LevelL2 {
		mac := hmac.New(sha256.New, behaviorKey)
		fmt.Fprintf(mac, "value:%s:%s", kind, raw)
		digest := hex.EncodeToString(mac.Sum(nil)[:16])
		if len(s.hashes) < 256 {
			s.hashes[digest] = struct{}{}
		} else if _, ok := s.hashes[digest]; !ok {
			s.incomplete = true
		}
	}
	return MaskValue(kind, raw)
}

func (s *responseStats) values() []string {
	hashes := make([]string, 0, len(s.hashes))
	for h := range s.hashes {
		hashes = append(hashes, h)
	}
	sort.Strings(hashes)
	return hashes
}

func trafficFingerprint(ex HTTPExchange) string {
	if behaviorKey == nil {
		return ""
	}
	mac := hmac.New(sha256.New, behaviorKey)
	fmt.Fprintf(mac, "exchange:%q:%q:%q:%q:%q:%d:%d\n", ex.Host, ex.SourceIP, ex.Method, ex.RawPath, ex.RawQuery, ex.StatusCode, ex.ResponseBytes)
	_ = ex.RequestHeaders.Write(mac)
	fmt.Fprintf(mac, "\n%d:%s", len(ex.RequestBody), ex.RequestBody)
	_ = ex.ResponseHeaders.Write(mac)
	fmt.Fprintf(mac, "\n%d:%s", len(ex.ResponseBody), ex.ResponseBody)
	return hex.EncodeToString(mac.Sum(nil)[:16])
}
