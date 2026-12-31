package protocol

import "ocula/agent/internal/hostmetrics"

const (
	DirectionQuery        = "query"
	DirectionHeader       = "header"
	DirectionRequestBody  = "request_body"
	DirectionResponseBody = "response_body"
)

const (
	AuthTypeNone   = "none"
	AuthTypeBearer = "bearer"
	AuthTypeCookie = "cookie"
	AuthTypeAPIKey = "api_key"
	AuthTypeBasic  = "basic"
)

const (
	LevelL1 = "L1"
	LevelL2 = "L2"
	LevelL3 = "L3"
	LevelL4 = "L4"
)

const (
	ModeProxy   = "proxy"
	ModeMirror  = "mirror"
	ModeReplay  = "replay"
	ModeSniff   = "sniff"
	ModeLogs    = "logs"
	ModeUnified = "unified"
)

const (
	DataTypeChinaIDCard = "china_id_card"
	DataTypeBankCard    = "bank_card"
	DataTypeCNPhone     = "cn_phone"
	DataTypeEmail       = "email"
	DataTypeAliyunAK    = "aliyun_ak"
	DataTypeAWSAK       = "aws_ak"
	DataTypePrivateKey  = "private_key"
	DataTypeJWT         = "jwt"
	DataTypePassword    = "password"
	DataTypeSecretKey   = "secret_key"
)

const (
	SignalWeakPassword       = "weak_password"
	SignalCleartextBasicAuth = "cleartext_basic_auth"
	SignalXSSPayload         = "xss_payload"
	SignalXSSReflected       = "xss_reflected"
	SignalSQLiPayload        = "sqli_payload"
	SignalSQLErrorLeak       = "sql_error_leak"
	SignalPathTraversal      = "path_traversal"
	SignalCmdInjectionOrSSRF = "cmd_injection_or_ssrf"
	SignalSensitiveDebugPath = "sensitive_debug_path"
	SignalStackTraceLeak     = "stack_trace_leak"
)

// SecuritySignal represents a lightweight edge web-security signal emitted by the agent.
type SecuritySignal struct {
	SignalType    string `json:"signalType"`
	Direction     string `json:"direction"`
	Location      string `json:"location"`
	SampleSnippet string `json:"sampleSnippet,omitempty"`
}

// IngestFinding aligns 1:1 with web/src/lib/protocol.ts IngestFindingSchema.
type IngestFinding struct {
	ArtifactSHA256 string `json:"artifactSha256,omitempty"`
	KeyEvidence    string `json:"keyEvidence,omitempty"`
	Direction      string `json:"direction"`
	JSONPath       string `json:"jsonPath"`
	DataType       string `json:"dataType"`
	Level          string `json:"level"`
	MatchedCount   int    `json:"matchedCount"`
	MaskedSample   string `json:"maskedSample"`
}

// MaskedRequest aligns 1:1 with web/src/lib/protocol.ts MaskedRequestSchema.
type MaskedRequest struct {
	QueryKeys   []string            `json:"queryKeys"`
	HeaderKeys  []string            `json:"headerKeys"`
	MaskedQuery string              `json:"maskedQuery"`
	ContentType string              `json:"contentType"`
	BodyPreview *RequestBodyPreview `json:"bodyPreview,omitempty"`
}

type RequestBodyPreview struct {
	Kind  string `json:"kind"`
	Shape string `json:"shape,omitempty"`
}

// EphemeralRaw holds raw HTTP request/response data for console-side
// encrypted snapshot storage and full packet inspection when a request hits
// at least one sensitive finding or security signal.
type EphemeralRaw struct {
	RequestLine     string            `json:"requestLine,omitempty"`
	RequestHeaders  map[string]string `json:"requestHeaders,omitempty"`
	QueryString     string            `json:"queryString,omitempty"`
	RequestBody     string            `json:"requestBody,omitempty"`
	ResponseStatus  int               `json:"responseStatus,omitempty"`
	ResponseHeaders map[string]string `json:"responseHeaders,omitempty"`
	ResponseBody    string            `json:"responseBody,omitempty"`
	RequestSnippet  string            `json:"requestSnippet,omitempty"`
	ResponseSnippet string            `json:"responseSnippet,omitempty"`
	Truncated       bool              `json:"truncated,omitempty"`
}

// PlaintextHTTP identifies a hop reassembled from unencrypted HTTP packets.
type PlaintextHTTP struct {
	Scope           string `json:"scope"`
	DestinationPort uint16 `json:"destinationPort"`
}

type TraversalResponse struct {
	Coverage      string `json:"coverage"`
	FileDisclosed bool   `json:"fileDisclosed"`
}

// AttackTrace describes the observed hop, separate from client-supplied forwarding headers.
type AttackTrace struct {
	PeerIP      string `json:"peerIp,omitempty"`
	TargetIP    string `json:"targetIp,omitempty"`
	TargetPort  uint16 `json:"targetPort,omitempty"`
	DurationMS  *int64 `json:"durationMs,omitempty"`
	UserAgent   string `json:"userAgent,omitempty"`
	XFF         string `json:"xff,omitempty"`
	RealIP      string `json:"realIp,omitempty"`
	RequestID   string `json:"requestId,omitempty"`
	Traceparent string `json:"traceparent,omitempty"`
}

type RiskPacket struct {
	RequestHeaders  map[string]string `json:"requestHeaders"`
	ResponseHeaders map[string]string `json:"responseHeaders"`
	QueryString     string            `json:"queryString,omitempty"`
	RequestBody     string            `json:"requestBody,omitempty"`
	ResponseBody    string            `json:"responseBody,omitempty"`
	Truncated       bool              `json:"truncated"`
}

type BusinessSnapshot struct {
	RequestHeaders map[string]string `json:"requestHeaders,omitempty"`
	Request        map[string]any    `json:"request,omitempty"`
	Response       map[string]any    `json:"response,omitempty"`
}

// PassiveHTTP is ephemeral, independently filtered on both sides of the transport.
type PassiveHTTP struct {
	RequestHeaders  map[string]string `json:"requestHeaders"`
	ResponseHeaders map[string]string `json:"responseHeaders"`
	Query           map[string]any    `json:"query,omitempty"`
	Request         any               `json:"request,omitempty"`
	Response        any               `json:"response,omitempty"`
}

// IngestEvent aligns 1:1 with web/src/lib/protocol.ts IngestEventSchema.
type IngestEvent struct {
	RequestPath           *RequestPath       `json:"requestPath,omitempty"`
	CapturePort           uint16             `json:"capturePort,omitempty"`
	PacketRouteID         string             `json:"packetRouteId,omitempty"`
	Quality               *VisitQuality      `json:"quality,omitempty"`
	ReportingRevision     string             `json:"-"`
	Packet                *RiskPacket        `json:"-"`
	SampleReady           bool               `json:"sampleReady,omitempty"`
	PasswordCheck         string             `json:"passwordCheck,omitempty"`
	HasPacket             bool               `json:"hasPacket,omitempty"`
	PassiveHTTP           *PassiveHTTP       `json:"passiveHttp,omitempty"`
	Business              *BusinessSnapshot  `json:"-"`
	HasBusiness           bool               `json:"hasBusiness,omitempty"`
	OccurredAt            string             `json:"occurredAt"`
	Host                  string             `json:"host"`
	Method                string             `json:"method"`
	RawPath               string             `json:"rawPath"`
	NormalizedPath        string             `json:"normalizedPath"`
	StatusCode            int                `json:"statusCode"`
	AuthType              string             `json:"authType"`
	SourceIP              string             `json:"sourceIp"`
	ActorHash             string             `json:"actorHash"`
	ResponseBytes         int                `json:"responseBytes"`
	ResponseContentType   string             `json:"responseContentType,omitempty"`
	IDTokenSample         *string            `json:"idTokenSample,omitempty"`
	Findings              []IngestFinding    `json:"findings"`
	SecuritySignals       []SecuritySignal   `json:"securitySignals,omitempty"`
	AttackTrace           *AttackTrace       `json:"attackTrace,omitempty"`
	AttackRequestID       string             `json:"attackRequestId,omitempty"`
	TraversalResponse     *TraversalResponse `json:"traversalResponse,omitempty"`
	MaskedRequest         MaskedRequest      `json:"maskedRequest"`
	MaskedResponseSnippet string             `json:"maskedResponseSnippet"`
	EphemeralRaw          *EphemeralRaw      `json:"ephemeralRaw,omitempty"`
	PlaintextHTTP         *PlaintextHTTP     `json:"plaintextHttp,omitempty"`
	RequestKeys           []string           `json:"requestKeys"`
	ResponseKeys          []string           `json:"responseKeys"`

	TrafficFingerprint         string   `json:"trafficFingerprint,omitempty"`
	ResponseValueHashes        []string `json:"responseValueHashes,omitempty"`
	ResponseValuesIncomplete   bool     `json:"responseValuesIncomplete,omitempty"`
	ResponseDistinctPhoneCount *int     `json:"responseDistinctPhoneCount,omitempty"`
}

// IngestBatchRequest aligns 1:1 with web/src/lib/protocol.ts IngestBatchRequestSchema.
type IngestBatchRequest struct {
	AgentVersion string        `json:"agentVersion,omitempty"`
	Mode         string        `json:"mode,omitempty"`
	LogBatch     *LogBatch     `json:"logBatch,omitempty"`
	Events       []IngestEvent `json:"events"`
}

type PortRules map[uint16]bool

type PortInventory struct {
	Auto       bool     `json:"auto"`
	Candidates []uint16 `json:"candidates"`
	Active     []uint16 `json:"active"`
}

type CollectionPolicy struct {
	NginxErrors bool       `json:"nginxErrors,omitempty"`
	DockerLogs  bool       `json:"dockerLogs,omitempty"`
	Security    bool       `json:"security,omitempty"`
	PortRules   *PortRules `json:"portRules,omitempty"`
	Host        bool       `json:"host"`
	Network     bool       `json:"network"`
	Discovery   bool       `json:"discovery"`
	Logs        bool       `json:"logs"`
}

type ModuleStatus struct {
	PortInventory *PortInventory   `json:"portInventory,omitempty"`
	Applied       CollectionPolicy `json:"applied"`
	NetworkState  string           `json:"networkState"`
	Interface     string           `json:"iface"`
	Ports         string           `json:"ports"`
	Captured      int64            `json:"captured"`
}

// HeartbeatStats reports runtime health metrics of the capture agent.
type HeartbeatStats struct {
	LogEvidence   bool                       `json:"logEvidence,omitempty"`
	FlowActive    *bool                      `json:"flowActive,omitempty"`
	ClockMs       int64                      `json:"clockMs,omitempty"`
	Reporting     *ReportingStats            `json:"reporting,omitempty"`
	Modules       *ModuleStatus              `json:"modules,omitempty"`
	Host          *hostmetrics.Snapshot      `json:"host,omitempty"`
	SoftwareAudit *hostmetrics.SoftwareAudit `json:"softwareAudit,omitempty"`

	Queued         int                  `json:"queued"`
	SentEvents     int64                `json:"sentEvents"`
	SentBatches    int64                `json:"sentBatches"`
	DroppedCount   int64                `json:"droppedCount"`
	FailedBatches  int64                `json:"failedBatches"`
	UptimeSec      int64                `json:"uptimeSec"`
	SmartLogs      bool                 `json:"smartLogs,omitempty"`
	LogCollections []LogCollectionStats `json:"logCollections,omitempty"`
	LogSources     bool                 `json:"logSources,omitempty"`
	LogCollection  *LogCollectionStats  `json:"logCollection,omitempty"`
}

// HeartbeatRequest is sent periodically to POST /api/v1/agents/heartbeat.
type HeartbeatRequest struct {
	Flows           *FlowBatch       `json:"flows,omitempty"`
	AgentVersion    string           `json:"agentVersion,omitempty"`
	Version         string           `json:"version,omitempty"`
	Mode            string           `json:"mode,omitempty"`
	Hostname        string           `json:"hostname,omitempty"`
	Stats           HeartbeatStats   `json:"stats"`
	LogSourceResult *LogSourceResult `json:"logSourceResult,omitempty"`
}
