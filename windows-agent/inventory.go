package main

import (
	"encoding/binary"
	"net/netip"
	"regexp"
	"strings"
	"time"
)

type process struct {
	PID  uint32   `json:"pid"`
	Name string   `json:"name"`
	RSS  uint64   `json:"rss,omitempty"`
	CPU  *float64 `json:"cpu,omitempty"`
}
type socket struct {
	Local  string `json:"local"`
	Remote string `json:"remote,omitempty"`
	PID    uint32 `json:"pid"`
	Name   string `json:"name,omitempty"`
}
type inventory struct {
	RDP            *bool     `json:"rdp,omitempty"`
	SMB1           *bool     `json:"smb1,omitempty"`
	StartupChanged *bool     `json:"startupChanged,omitempty"`
	Top            []process `json:"top,omitempty"`
	Sockets        []socket  `json:"sockets,omitempty"`
	Listening      int       `json:"listening"`
	Established    int       `json:"established"`
	TCPReadable    bool      `json:"tcpReadable"`
	Partial        bool      `json:"partial,omitempty"`
}
type procTime struct{ created, used int64 }
type audit struct {
	Installed    []string  `json:"windowsKB,omitempty"`
	Defender     *bool     `json:"defenderRealtime,omitempty"`
	At           time.Time `json:"auditedAt"`
	Architecture string    `json:"architecture"`
	BIOS         string    `json:"biosVersion,omitempty"`
	Vendor       string    `json:"biosVendor,omitempty"`
	Date         string    `json:"biosDate,omitempty"`
	Model        string    `json:"productName,omitempty"`
	Microcode    string    `json:"microcode,omitempty"`
	Components   []object  `json:"components"`
	Source       string    `json:"osUpdateSource"`
	Updates      []object  `json:"osUpdates"`
}
type auditCache struct {
	current *audit
	pending chan *audit
}

func (c *auditCache) get(collect func() *audit) *audit {
	if c.pending != nil {
		select {
		case c.current = <-c.pending:
			c.pending = nil
		default:
		}
	}
	if c.pending == nil && (c.current == nil || time.Since(c.current.At) > 6*time.Hour) {
		ch := make(chan *audit, 1)
		c.pending = ch
		go func() { ch <- collect() }()
	}
	return c.current
}

// MIB_TCPROW_OWNER_PID encodes ports and addresses in network byte order.
func tcpRows(buf []byte, visit func(uint32, netip.AddrPort, netip.AddrPort, uint32)) bool {
	if len(buf) < 4 {
		return false
	}
	count := int(binary.LittleEndian.Uint32(buf))
	if count > (len(buf)-4)/24 {
		return false
	}
	peer := func(b []byte) netip.AddrPort {
		return netip.AddrPortFrom(netip.AddrFrom4([4]byte(b)), binary.BigEndian.Uint16(b[4:]))
	}
	for i := range count {
		b := buf[4+24*i:]
		visit(binary.LittleEndian.Uint32(b), peer(b[4:]), peer(b[12:]), binary.LittleEndian.Uint32(b[20:]))
	}
	return true
}

var productNames = []struct {
	name    string
	pattern *regexp.Regexp
}{
	{"nginx", regexp.MustCompile(`(?i)^nginx\b`)},
	{"tomcat", regexp.MustCompile(`(?i)^(apache )?tomcat\b`)},
	{"node", regexp.MustCompile(`(?i)^node\.js\b`)},
	{"java", regexp.MustCompile(`(?i)^(java(\(tm\))?|openjdk|eclipse temurin|jdk)\b`)},
	{"dotnet", regexp.MustCompile(`(?i)^(microsoft )?\.net (core |asp\.net core )?(runtime|hosting|sdk|windows desktop runtime)\b`)},
	{"sqlserver", regexp.MustCompile(`(?i)^microsoft sql server [0-9]{4}( \(64-bit\))?$`)},
	{"mysql", regexp.MustCompile(`(?i)^mysql server\b`)},
	{"postgres", regexp.MustCompile(`(?i)^postgresql\b`)},
	{"redis", regexp.MustCompile(`(?i)^redis\b`)},
}
var productVersion = regexp.MustCompile(`^[0-9][a-zA-Z0-9_.+~-]{0,63}$`)

func (a *audit) add(name, version string) {
	version = strings.TrimSpace(version)
	if !productVersion.MatchString(version) || len(a.Components) >= 120 {
		return
	}
	for _, v := range a.Components {
		if v["name"] == name && v["version"] == version {
			return
		}
	}
	a.Components = append(a.Components, object{"name": name, "version": version, "source": "package"})
}
