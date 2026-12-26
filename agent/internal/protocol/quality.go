package protocol

import (
	"net"
	"strings"
)

// VisitQuality carries only classification and validated addresses, never raw header values.
type VisitQuality struct {
	Client    string   `json:"client,omitempty"`
	PeerIP    string   `json:"peerIp,omitempty"`
	Forwarded []string `json:"forwarded,omitempty"`
	Invalid   bool     `json:"invalid,omitempty"`
	Family    string   `json:"family"`
}

func ClientFamily(ua string) string {
	ua = strings.ToLower(strings.TrimSpace(ua))
	if ua == "" || ua == "-" {
		return "absent"
	}
	for _, group := range []struct {
		class string
		names []string
	}{
		{"probe", []string{"ocula-healthcheck", "kube-probe", "elb-healthchecker", "googlehc", "prometheus"}},
		{"scheduled", []string{"cron", "quartz", "xxl-job", "kube-cronjob", "airflow"}},
		{"service", []string{"grpc", "grpc-go", "java", "go-http-client", "okhttp", "apache-httpclient"}},
		{"browser", []string{"mozilla", "micromessenger", "dalvik"}},
	} {
		for _, name := range group.names {
			if ua == name || strings.HasPrefix(ua, name+"/") || strings.HasPrefix(ua, name+" ") {
				return group.class
			}
		}
	}
	return "other"
}

// Only a category travels with the observation, never the raw UA.
func ClientType(ua string) string {
	s := strings.ToLower(strings.TrimSpace(ua))
	switch {
	case s == "" || s == "-":
		return "absent"
	case strings.Contains(s, "miniprogram") || strings.Contains(s, "mini-program"):
		return "mini"
	case strings.Contains(s, "micromessenger/"):
		return "wechat"
	case strings.Contains(s, "sqlmap") || strings.Contains(s, "nuclei/") || strings.Contains(s, "nikto/") || strings.Contains(s, "zgrab") || strings.Contains(s, "masscan"):
		return "scanner"
	case strings.Contains(s, "bot/") || strings.Contains(s, "crawler") || strings.Contains(s, "spider") || strings.Contains(s, "headlesschrome"):
		return "bot"
	case strings.HasPrefix(s, "dalvik/") || strings.Contains(s, "cfnetwork/") || strings.Contains(s, "; wv)") || strings.Contains(s, "android") && strings.Contains(s, "okhttp"):
		return "app"
	case strings.HasPrefix(s, "curl/") || strings.HasPrefix(s, "wget/") || strings.HasPrefix(s, "python-") || strings.HasPrefix(s, "postmanruntime/") || strings.HasPrefix(s, "axios/"):
		return "script"
	default:
		return ClientFamily(s)
	}
}

func NetworkQuality(peer, xff, realIP, ua string) *VisitQuality {
	ip := net.ParseIP(peer)
	if ip == nil {
		return nil
	}
	q := &VisitQuality{PeerIP: ip.String(), Family: ClientFamily(ua), Client: ClientType(ua)}
	if xff == "" {
		if strings.Contains(realIP, ",") {
			q.Invalid = true
			return q
		}
		xff = realIP
	}
	if xff == "" {
		return q
	}
	if len(xff) >= 1024 || strings.Count(xff, ",") >= 16 {
		q.Invalid = true
		return q
	}
	for _, part := range strings.Split(xff, ",") {
		addr := net.ParseIP(strings.TrimSpace(part))
		if addr == nil {
			q.Forwarded = nil
			q.Invalid = true
			return q
		}
		q.Forwarded = append(q.Forwarded, addr.String())
	}
	return q
}
