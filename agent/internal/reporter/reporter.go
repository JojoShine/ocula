package reporter

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"ocula/agent/enroll"
	"ocula/agent/internal/hostmetrics"
	"ocula/agent/internal/protocol"
)

const (
	DefaultQueueCapacity     = 5000
	DefaultBatchSize         = 50
	DefaultFlushInterval     = 2 * time.Second
	DefaultHeartbeatInterval = 30 * time.Second
	DefaultHTTPTimeout       = 5 * time.Second
)

type Config struct {
	Flows interface {
		Snapshot() (bool, *protocol.FlowBatch)
		Apply(epoch, ack string, options ...bool)
	}
	Reporting          *atomic.Pointer[protocol.ReportingPolicy]
	OnPolicy           func(protocol.CollectionPolicy)
	Modules            func() protocol.ModuleStatus
	HostSample         func() *hostmetrics.Snapshot
	SoftwareAudit      func() *hostmetrics.SoftwareAudit
	ServerURL          string
	Token              string
	Mode               string
	AgentVersion       string
	QueueCapacity      int
	BatchSize          int
	FlushInterval      time.Duration
	HeartbeatInterval  time.Duration
	HTTPClient         *http.Client
	RequireReceipt     bool
	Logger             *log.Logger
	OnLogCollections   func([]protocol.LogCollection)
	LogStats           func() []protocol.LogCollectionStats
	OnLogCollection    func(*protocol.LogCollection)
	LogCollectionStats func() *protocol.LogCollectionStats
}

// Reporter buffers masked IngestEvents in a bounded non-blocking channel,
// flushes gzipped batches to POST /api/v1/ingest/batch, and sends periodic heartbeats.
type Reporter struct {
	delivered sync.Map // last acknowledged sample per log metric
	cfg       Config
	client    *http.Client
	hostname  string
	logger    *log.Logger

	passiveCount, packetCount, lastPassive, lastPacket, reportErrors atomic.Int64
	packetSlots                                                      atomic.Int64
	queue                                                            chan protocol.IngestEvent
	startTime                                                        time.Time

	droppedCount  atomic.Int64
	sentEvents    atomic.Int64
	sentBatches   atomic.Int64
	failedBatches atomic.Int64

	stopCh    chan struct{}
	closed    atomic.Bool
	closeOnce sync.Once
	wg        sync.WaitGroup
}

func New(cfg Config) *Reporter {
	if cfg.QueueCapacity <= 0 {
		cfg.QueueCapacity = DefaultQueueCapacity
	}
	if cfg.BatchSize <= 0 {
		cfg.BatchSize = DefaultBatchSize
	}
	if cfg.FlushInterval <= 0 {
		cfg.FlushInterval = DefaultFlushInterval
	}
	if cfg.HeartbeatInterval <= 0 {
		cfg.HeartbeatInterval = DefaultHeartbeatInterval
	}
	if cfg.AgentVersion == "" {
		cfg.AgentVersion = "0.1.0"
	}
	if cfg.Mode == "" {
		cfg.Mode = protocol.ModeProxy
	}
	cfg.ServerURL = strings.TrimRight(strings.TrimSpace(cfg.ServerURL), "/")

	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: DefaultHTTPTimeout}
	}
	logger := cfg.Logger
	if logger == nil {
		logger = log.New(io.Discard, "", 0)
	}
	hostname, _ := os.Hostname()

	return &Reporter{
		cfg:       cfg,
		client:    client,
		hostname:  hostname,
		logger:    logger,
		queue:     make(chan protocol.IngestEvent, cfg.QueueCapacity),
		startTime: time.Now(),
		stopCh:    make(chan struct{}),
	}
}

// StartBatches is for services that own the heartbeat and policy lifecycle.
func (r *Reporter) StartBatches() {
	r.wg.Add(1)
	go r.flushLoop()
}

// Start launches background batch flushing and heartbeat goroutines.
func (r *Reporter) Start() {
	r.wg.Add(2)
	go r.flushLoop()
	go r.heartbeatLoop()
}

// Enqueue adds an event to the bounded buffer without ever blocking the caller.
// When the buffer is full (or closed), the event is immediately dropped and counted.
func (r *Reporter) Enqueue(ev protocol.IngestEvent) bool {
	if r.closed.Load() {
		r.droppedCount.Add(1)
		return false
	}
	// Large packet candidates share a fixed budget. Keep normal event delivery
	// working even if the evidence endpoint is slow.
	if ev.Packet != nil && r.packetSlots.Add(1) > 96 {
		r.packetSlots.Add(-1)
		ev.Packet = nil
		ev.HasPacket = false
		ev.SampleReady, ev.PasswordCheck = false, ""
	}
	select {
	case r.queue <- ev:
		return true
	default:
		if ev.Packet != nil {
			r.packetSlots.Add(-1)
		}
		r.droppedCount.Add(1)
		return false
	}
}

// Stats returns current counters for monitoring and heartbeats.
func (r *Reporter) Stats() protocol.HeartbeatStats {
	stats := protocol.HeartbeatStats{
		ClockMs:       time.Now().UnixMilli(),
		Queued:        len(r.queue),
		SentEvents:    r.sentEvents.Load(),
		SentBatches:   r.sentBatches.Load(),
		DroppedCount:  r.droppedCount.Load(),
		FailedBatches: r.failedBatches.Load(),
		UptimeSec:     int64(time.Since(r.startTime).Seconds()),
		LogSources:    true, SmartLogs: true,
	}
	if r.cfg.Reporting != nil {
		stats.Reporting = r.reportingStats()
	}
	if r.cfg.Modules != nil {
		state := r.cfg.Modules()
		stats.Modules = &state
	}
	if r.cfg.LogStats != nil {
		stats.LogCollections = r.cfg.LogStats()
		total := protocol.LogCollectionStats{State: "waiting_source"}
		for i, item := range stats.LogCollections {
			if i == 0 || total.State == "collecting" {
				total.State = item.State
			}
			total.ConfirmedLines += item.ConfirmedLines
			total.SkippedLines += item.SkippedLines
			total.Retries += item.Retries
		}
		if len(stats.LogCollections) == 1 {
			total.Path = stats.LogCollections[0].Path
		}
		stats.LogCollection = &total
	} else if r.cfg.LogCollectionStats != nil {
		stats.LogCollection = r.cfg.LogCollectionStats()
	}
	return stats
}

// Close signals background loops to stop, drains remaining buffered events, and flushes them.
func (r *Reporter) Close(ctx context.Context) error {
	var err error
	r.closeOnce.Do(func() {
		r.closed.Store(true)
		close(r.stopCh)

		done := make(chan struct{})
		go func() {
			r.wg.Wait()
			close(done)
		}()

		select {
		case <-done:
		case <-ctx.Done():
			err = ctx.Err()
		}
	})
	return err
}

func (r *Reporter) flushLoop() {
	defer r.wg.Done()
	ticker := time.NewTicker(r.cfg.FlushInterval)
	defer ticker.Stop()

	const maxBatchRawBytes = 4 * 1024 * 1024
	rawBytes := func(ev protocol.IngestEvent) int {
		if ev.EphemeralRaw == nil {
			return 0
		}
		return len(ev.EphemeralRaw.RequestBody) + len(ev.EphemeralRaw.ResponseBody) +
			len(ev.EphemeralRaw.RequestSnippet) + len(ev.EphemeralRaw.ResponseSnippet)
	}

	batch := make([]protocol.IngestEvent, 0, r.cfg.BatchSize)
	batchBytes := 0
	flush := func(ctx context.Context) {
		if len(batch) == 0 {
			return
		}
		if err := r.SendBatch(ctx, batch); err != nil {
			r.logger.Printf("[ocula-agent] batch flush failed (%d events): %v", len(batch), err)
		}
		for i := range batch {
			if batch[i].Packet != nil {
				r.packetSlots.Add(-1)
			}
		}
		clear(batch)
		batch = batch[:0]
		batchBytes = 0
	}

	for {
		select {
		case ev := <-r.queue:
			evBytes := rawBytes(ev)
			if len(batch) > 0 && batchBytes+evBytes > maxBatchRawBytes {
				flush(context.Background())
			}
			batch = append(batch, ev)
			batchBytes += evBytes
			if len(batch) >= r.cfg.BatchSize || batchBytes >= maxBatchRawBytes {
				flush(context.Background())
			}
		case <-ticker.C:
			flush(context.Background())
		case <-r.stopCh:
			// Drain all remaining events in the bounded channel before returning.
			for {
				select {
				case ev := <-r.queue:
					evBytes := rawBytes(ev)
					if len(batch) > 0 && batchBytes+evBytes > maxBatchRawBytes {
						flush(context.Background())
					}
					batch = append(batch, ev)
					batchBytes += evBytes
					if len(batch) >= r.cfg.BatchSize || batchBytes >= maxBatchRawBytes {
						flush(context.Background())
					}
				default:
					flush(context.Background())
					return
				}
			}
		}
	}
}

func (r *Reporter) heartbeatLoop() {
	defer r.wg.Done()
	// Fire an initial heartbeat asynchronously shortly after startup.
	if r.cfg.ServerURL != "" {
		_ = r.SendHeartbeat(context.Background())
	}

	ticker := time.NewTicker(r.cfg.HeartbeatInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			if err := r.SendHeartbeat(context.Background()); err != nil {
				r.logger.Printf("[ocula-agent] heartbeat failed: %v", err)
			}
		case <-r.stopCh:
			return
		}
	}
}

// SendBatch sends a single gzip-compressed IngestBatchRequest immediately.
func (r *Reporter) SendBatch(ctx context.Context, events []protocol.IngestEvent) error {
	return r.sendBatch(ctx, nil, events)
}

func (r *Reporter) SendLogBatch(ctx context.Context, batch protocol.LogBatch, events []protocol.IngestEvent) error {
	return r.sendBatch(ctx, &batch, events)
}

type logDeliveryStatus int

func (status logDeliveryStatus) Error() string {
	return fmt.Sprintf("ingest batch returned HTTP %d", status)
}

func (status logDeliveryStatus) Permanent() bool {
	return status < 500 && status != http.StatusRequestTimeout && status != http.StatusTooManyRequests
}

func (r *Reporter) sendBatch(ctx context.Context, receipt *protocol.LogBatch, events []protocol.IngestEvent) error {
	if len(events) == 0 {
		return nil
	}
	if r.cfg.ServerURL == "" {
		r.failedBatches.Add(1)
		return fmt.Errorf("server URL is empty")
	}

	events = r.authorizedEvents(events)
	payload := protocol.IngestBatchRequest{
		AgentVersion: r.cfg.AgentVersion,
		Mode:         r.cfg.Mode,
		LogBatch:     receipt,
		Events:       events,
	}

	rawJSON, err := json.Marshal(payload)
	if err != nil {
		r.failedBatches.Add(1)
		return fmt.Errorf("marshal batch: %w", err)
	}

	var gzBuf bytes.Buffer
	gzWriter := gzip.NewWriter(&gzBuf)
	if _, err := gzWriter.Write(rawJSON); err != nil {
		_ = gzWriter.Close()
		r.failedBatches.Add(1)
		return fmt.Errorf("gzip batch: %w", err)
	}
	if err := gzWriter.Close(); err != nil {
		r.failedBatches.Add(1)
		return fmt.Errorf("gzip close: %w", err)
	}

	endpoint := r.cfg.ServerURL + "/api/v1/ingest/batch"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, &gzBuf)
	if err != nil {
		r.failedBatches.Add(1)
		return fmt.Errorf("build batch request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Content-Encoding", "gzip")
	req.Header.Set("User-Agent", "ocula-agent/"+r.cfg.AgentVersion)
	if r.cfg.Token != "" {
		req.Header.Set("Authorization", "Bearer "+r.cfg.Token)
	}

	client := *r.client
	if r.cfg.Mode == protocol.ModeUnified {
		client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	}
	resp, err := client.Do(req)
	if err != nil {
		r.failedBatches.Add(1)
		return fmt.Errorf("post batch: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		r.failedBatches.Add(1)
		return logDeliveryStatus(resp.StatusCode)
	}
	if receipt != nil {
		var reply struct {
			OK       bool               `json:"ok"`
			Accepted int                `json:"accepted"`
			Batch    *protocol.LogBatch `json:"logBatch"`
		}
		if err := json.NewDecoder(io.LimitReader(resp.Body, 16<<10)).Decode(&reply); err != nil ||
			!reply.OK || reply.Accepted != len(events) || reply.Batch == nil || *reply.Batch != *receipt {
			r.failedBatches.Add(1)
			return fmt.Errorf("missing matching log batch acknowledgment")
		}
	} else if r.cfg.Mode == protocol.ModeUnified && slices.ContainsFunc(events, func(e protocol.IngestEvent) bool { return e.HasBusiness || e.HasPacket || e.PassiveHTTP != nil }) {
		if err := r.sendBusiness(ctx, resp.Body, events); err != nil {
			r.reportErrors.Add(1)
			r.logger.Printf("[ocula-agent] %v", err)
			r.failedBatches.Add(1)
		}
	} else {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	}

	r.sentBatches.Add(1)
	r.sentEvents.Add(int64(len(events)))
	return nil
}

// SendHeartbeat posts runtime statistics to POST /api/v1/agents/heartbeat.
func (r *Reporter) SendHeartbeat(ctx context.Context) error {
	if r.cfg.ServerURL == "" {
		return nil
	}

	payload := protocol.HeartbeatRequest{
		AgentVersion: r.cfg.AgentVersion,
		Version:      r.cfg.AgentVersion,
		Mode:         r.cfg.Mode,
		Hostname:     r.hostname,
		Stats:        r.Stats(),
	}
	payload.Stats.LogEvidence = r.cfg.Mode == protocol.ModeUnified && r.cfg.Token != "" && strings.HasPrefix(r.cfg.ServerURL, "https://") && os.Getenv("OCULA_LOG_EVIDENCE") == "1"
	if r.cfg.HostSample != nil {
		payload.Stats.Host = r.cfg.HostSample()
	}
	if r.cfg.SoftwareAudit != nil {
		payload.Stats.SoftwareAudit = r.cfg.SoftwareAudit()
	}
	if r.cfg.Flows != nil {
		active, batch := r.cfg.Flows.Snapshot()
		payload.Stats.FlowActive = &active
		payload.Flows = batch
	}
	probe, err := r.postHeartbeat(ctx, payload)
	if err != nil || probe == nil {
		return err
	}
	payload.Flows = nil
	payload.LogSourceResult = inspectLogs(*probe)
	if payload.LogSourceResult == nil {
		return nil
	}
	_, err = r.postHeartbeat(ctx, payload)
	return err
}

func (r *Reporter) postHeartbeat(ctx context.Context, payload protocol.HeartbeatRequest) (*protocol.LogSourceProbe, error) {
	rawJSON, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("marshal heartbeat: %w", err)
	}

	endpoint := r.cfg.ServerURL + "/api/v1/agents/heartbeat"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(rawJSON))
	if err != nil {
		return nil, fmt.Errorf("build heartbeat request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "ocula-agent/"+r.cfg.AgentVersion)
	if r.cfg.Token != "" {
		req.Header.Set("Authorization", "Bearer "+r.cfg.Token)
	}

	client := *r.client
	if r.cfg.Mode == protocol.ModeUnified {
		client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("post heartbeat: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		if r.cfg.Mode == protocol.ModeUnified && (resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden) {
			if r.cfg.OnPolicy != nil {
				r.ApplyReporting(nil, false)
				if r.cfg.Flows != nil {
					r.cfg.Flows.Apply("", "")
				}
				r.cfg.OnPolicy(protocol.CollectionPolicy{})
			}
			if r.cfg.OnLogCollections != nil {
				r.cfg.OnLogCollections(nil)
			}
		}
		return nil, fmt.Errorf("heartbeat returned HTTP %d", resp.StatusCode)
	}
	var reply struct {
		AgentTrust    *enroll.Trust `json:"agentTrust"`
		CaptureAlerts []struct {
			ID     string
			Metric string
		} `json:"captureAlerts"`
		Evidence *struct {
			ID     string `json:"id"`
			Metric string `json:"metric"`
		} `json:"logEvidence"`
		OK          bool                       `json:"ok"`
		FlowReject  string                     `json:"flowReject"`
		FlowDNS     bool                       `json:"flowDNS"`
		FlowProcess bool                       `json:"flowProcess"`
		FlowEpoch   string                     `json:"flowEpoch"`
		FlowAck     string                     `json:"flowAck"`
		Reporting   *protocol.ReportingPolicy  `json:"reporting"`
		Policy      *protocol.CollectionPolicy `json:"policy"`
		Probe       *protocol.LogSourceProbe   `json:"logSourceProbe"`
		Collections []protocol.LogCollection   `json:"logCollections"`
		Collection  json.RawMessage            `json:"logCollection"`
	}
	if json.NewDecoder(io.LimitReader(resp.Body, 256<<10)).Decode(&reply) != nil {
		if r.cfg.RequireReceipt {
			return nil, errors.New("invalid heartbeat receipt")
		}
		return nil, nil
	}
	if r.cfg.RequireReceipt && (!reply.OK || r.cfg.Mode == protocol.ModeUnified && reply.Policy == nil) {
		return nil, errors.New("missing heartbeat acknowledgement or policy")
	}
	if reply.OK && reply.AgentTrust != nil {
		if err := enroll.Rotate(&client, resp, reply.AgentTrust); err != nil {
			r.logger.Printf("retaining existing console trust: %v", err)
		}
	}
	if r.cfg.Mode == protocol.ModeUnified {
		if reply.Policy == nil {
			if reply.Probe != nil || reply.Collections != nil {
				return nil, errors.New("unified heartbeat missing policy")
			}
			return nil, nil
		}
		if r.cfg.Flows != nil {
			if !reply.Policy.Network {
				reply.FlowEpoch = ""
			}
			// Only retire the exact batch sent on this authenticated heartbeat.
			// Missing receipts are retryable until the server's freshness limit.
			var retired string
			if b := payload.Flows; b != nil && reply.FlowEpoch == b.Epoch && reply.OK {
				switch {
				case reply.FlowAck == b.ID:
					retired = b.ID
				case reply.FlowReject == b.ID || time.Since(time.UnixMilli(b.Start)) > 10*time.Minute:
					retired = b.ID
					r.failedBatches.Add(1)
					r.logger.Print("[ocula-agent] flow window rejected or expired, advancing to next window")
				}
			}
			r.cfg.Flows.Apply(reply.FlowEpoch, retired, reply.FlowDNS, reply.FlowProcess)
		}
		if reply.OK && payload.Stats.LogEvidence && payload.Stats.Host != nil && reply.Policy.Host && len(reply.CaptureAlerts) > 0 {
			upload, cancel := context.WithTimeout(ctx, 3*time.Second)
			for _, alert := range reply.CaptureAlerts {
				packet, ok := payload.Stats.Host.Evidence[alert.Metric]
				if !ok || len(packet.Counts) == 0 || alert.ID == "" {
					continue
				}
				enabled := reply.Policy.Security
				if strings.HasPrefix(alert.Metric, "nginx") {
					enabled = reply.Policy.NginxErrors
				}
				if strings.HasPrefix(alert.Metric, "docker") {
					enabled = reply.Policy.DockerLogs
				}
				if !enabled {
					continue
				}
				key := struct {
					ID string
					At int64
				}{alert.ID, packet.Counts[len(packet.Counts)-1].At}
				if prior, _ := r.delivered.Load(alert.Metric); prior == key {
					continue
				}
				body, _ := json.Marshal(struct {
					AlertID string `json:"alertId"`
					Metric  string `json:"metric"`
					hostmetrics.Capture
				}{alert.ID, alert.Metric, packet})
				if r.sendEvidence(upload, &client, body) {
					r.delivered.Store(alert.Metric, key)
				}
			}
			cancel()
		}
		if task := reply.Evidence; reply.OK && task != nil && len(task.ID) == 36 && payload.Stats.LogEvidence && reply.Policy.Host {
			p := reply.Policy
			items := hostmetrics.ReadEvidence(task.Metric, p.NginxErrors, p.DockerLogs, p.Security)
			data, _ := json.Marshal(map[string]any{"id": task.ID, "items": items})
			r.sendEvidence(ctx, &client, data)
		}
		r.ApplyReporting(reply.Reporting, reply.Policy.Network)
		if !reply.Policy.Logs {
			reply.Collections = []protocol.LogCollection{}
		}
		if !reply.Policy.Discovery && reply.Probe != nil && reply.Probe.Action == "discover" {
			reply.Probe = nil
		}
		if r.cfg.OnPolicy != nil {
			r.cfg.OnPolicy(*reply.Policy)
		}
	}
	if r.cfg.OnLogCollections != nil && reply.Collections != nil {
		if len(reply.Collections) > 8 {
			return nil, errors.New("too many log sources")
		}
		r.cfg.OnLogCollections(reply.Collections)
	} else if (r.cfg.OnLogCollection != nil || r.cfg.OnLogCollections != nil) && len(reply.Collection) > 0 {
		var collection *protocol.LogCollection
		if json.Unmarshal(reply.Collection, &collection) == nil {
			if r.cfg.OnLogCollections != nil {
				var sources []protocol.LogCollection
				if collection != nil {
					sources = append(sources, *collection)
				}
				r.cfg.OnLogCollections(sources)
			} else {
				r.cfg.OnLogCollection(collection)
			}
		}
	}
	return reply.Probe, nil
}

func (r *Reporter) sendEvidence(ctx context.Context, client *http.Client, data []byte) bool {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.cfg.ServerURL+"/api/v1/agents/log-evidence", bytes.NewReader(data))
	if err != nil {
		return false
	}
	req.Header.Set("Authorization", "Bearer "+r.cfg.Token)
	req.Header.Set("Content-Type", "application/json")
	result, err := client.Do(req)
	if err != nil {
		return false
	}
	result.Body.Close()
	return result.StatusCode == 200
}
