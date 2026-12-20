package protocol

import "time"

type ReportingScope struct {
	Host string `json:"host"`
	Path string `json:"path"`
	Port uint16 `json:"port,omitempty"`
}

type ProxyScope struct {
	ID            string `json:"id"`
	Host          string `json:"host"`
	Port          uint16 `json:"port"`
	BackendPrefix string `json:"backendPrefix"`
	PublicPrefix  string `json:"publicPrefix"`
}

type ReportingPolicy struct {
	ProxyScopes []ProxyScope     `json:"proxyScopes,omitempty"`
	Revision    string           `json:"revision"`
	Passive     bool             `json:"passive"`
	Packets     bool             `json:"packets"`
	Scopes      []ReportingScope `json:"scopes"`
	Until       time.Time        `json:"-"`
}

type ReportingStats struct {
	HTTPS       bool   `json:"https"`
	Revision    string `json:"revision"`
	Passive     int64  `json:"passive"`
	Packets     int64  `json:"packets"`
	LastPassive int64  `json:"lastPassive"`
	LastPacket  int64  `json:"lastPacket"`
	Errors      int64  `json:"errors"`
}
