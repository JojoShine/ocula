package protocol

// LogSourceProbe describes a read-only Nginx/HTTP log inspection on this Agent.
type LogSourceProbe struct {
	ID     string         `json:"id"`
	Action string         `json:"action"`
	Path   string         `json:"path,omitempty"`
	Source *LogCollection `json:"source,omitempty"`
}

type LogService struct {
	Service string `json:"service,omitempty"`
	Port    int    `json:"port,omitempty"`
}

type LogSourceCandidate struct {
	LogService
	Writing      bool                   `json:"writing,omitempty"`
	Mounted      bool                   `json:"mounted,omitempty"`
	Host         string                 `json:"host,omitempty"`
	Size         int64                  `json:"size"`
	Verification *LogSourceVerification `json:"verification,omitempty"`
	Path         string                 `json:"path"`
	Source       string                 `json:"source"`
	ModifiedAt   string                 `json:"modifiedAt"`
}

type LogSourceVerification struct {
	Status       string `json:"status"`
	Format       string `json:"format,omitempty"`
	ModifiedAt   string `json:"modifiedAt,omitempty"`
	SampledLines int    `json:"sampledLines"`
	MatchedLines int    `json:"matchedLines"`
}

type LogSourceResult struct {
	Services     []LogService           `json:"services,omitempty"`
	ID           string                 `json:"id"`
	Action       string                 `json:"action"`
	Candidates   []LogSourceCandidate   `json:"candidates,omitempty"`
	Verification *LogSourceVerification `json:"verification,omitempty"`
}

// LogCollection configures one continuous, read-only access-log source.
type LogCollection struct {
	Path        string            `json:"path"`
	Host        string            `json:"host,omitempty"`
	StartAtEnd  bool              `json:"startAtEnd"`
	NginxFormat string            `json:"nginxFormat,omitempty"`
	JSONFields  map[string]string `json:"jsonFields,omitempty"`
}

// LogBatch identifies one immutable batch until the receiver confirms it.
type LogBatch struct {
	StreamID string `json:"streamId"`
	Sequence int    `json:"sequence"`
}

type LogCollectionStats struct {
	Path           string `json:"path,omitempty"`
	State          string `json:"state"`
	ConfirmedLines int64  `json:"confirmedLines"`
	SkippedLines   int64  `json:"skippedLines"`
	ParseFailures  int64  `json:"parseFailures"`
	OversizedLines int64  `json:"oversizedLines"`
	Retries        int64  `json:"retries"`
}
