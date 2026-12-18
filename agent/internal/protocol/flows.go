package protocol

type Flow struct {
	Direction  string `json:"direction,omitempty"`
	First      int64  `json:"first,omitempty"`
	Last       int64  `json:"last,omitempty"`
	Since      int64  `json:"since,omitempty"`
	Domain     string `json:"domain,omitempty"`
	Process    string `json:"process,omitempty"`
	Local      string `json:"local"`
	Remote     string `json:"remote"`
	LocalPort  uint16 `json:"localPort"`
	RemotePort uint16 `json:"remotePort"`
	Protocol   string `json:"protocol"`
	Tx         uint64 `json:"tx"`
	Rx         uint64 `json:"rx"`
}

type FlowBatch struct {
	Tx      uint64 `json:"tx"`
	Rx      uint64 `json:"rx"`
	ID      string `json:"id"`
	Epoch   string `json:"epoch"`
	Start   int64  `json:"start"`
	End     int64  `json:"end"`
	Omitted int    `json:"omitted"`
	Skipped uint64 `json:"skipped"`
	Rows    []Flow `json:"rows"`
}
