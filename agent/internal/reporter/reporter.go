package reporter

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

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
	ServerURL         string
	Token             string
	Mode              string
	AgentVersion      string
	QueueCapacity     int
	BatchSize         int
	FlushInterval     time.Duration
	HeartbeatInterval time.Duration
	HTTPClient        *http.Client
	Logger            *log.Logger
}

// Reporter buffers masked IngestEvents in a bounded non-blocking channel,
// flushes gzipped batches to POST /api/v1/ingest/batch, and sends periodic heartbeats.
type Reporter struct {
	cfg      Config
	client   *http.Client
	hostname string
	logger   *log.Logger

	queue     chan protocol.IngestEvent
	startTime time.Time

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
	select {
	case r.queue <- ev:
		return true
	default:
		r.droppedCount.Add(1)
		return false
	}
}

// Stats returns current counters for monitoring and heartbeats.
func (r *Reporter) Stats() protocol.HeartbeatStats {
	return protocol.HeartbeatStats{
		Queued:        len(r.queue),
		SentEvents:    r.sentEvents.Load(),
		SentBatches:   r.sentBatches.Load(),
		DroppedCount:  r.droppedCount.Load(),
		FailedBatches: r.failedBatches.Load(),
		UptimeSec:     int64(time.Since(r.startTime).Seconds()),
	}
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

	batch := make([]protocol.IngestEvent, 0, r.cfg.BatchSize)
	flush := func(ctx context.Context) {
		if len(batch) == 0 {
			return
		}
		if err := r.SendBatch(ctx, batch); err != nil {
			r.logger.Printf("[ocula-agent] batch flush failed (%d events): %v", len(batch), err)
		}
		batch = batch[:0]
	}

	for {
		select {
		case ev := <-r.queue:
			batch = append(batch, ev)
			if len(batch) >= r.cfg.BatchSize {
				flush(context.Background())
			}
		case <-ticker.C:
			flush(context.Background())
		case <-r.stopCh:
			// Drain all remaining events in the bounded channel before returning.
			for {
				select {
				case ev := <-r.queue:
					batch = append(batch, ev)
					if len(batch) >= r.cfg.BatchSize {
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
	if len(events) == 0 {
		return nil
	}
	if r.cfg.ServerURL == "" {
		r.failedBatches.Add(1)
		return fmt.Errorf("server URL is empty")
	}

	payload := protocol.IngestBatchRequest{
		AgentVersion: r.cfg.AgentVersion,
		Mode:         r.cfg.Mode,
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

	resp, err := r.client.Do(req)
	if err != nil {
		r.failedBatches.Add(1)
		return fmt.Errorf("post batch: %w", err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		r.failedBatches.Add(1)
		return fmt.Errorf("ingest batch returned HTTP %d", resp.StatusCode)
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

	rawJSON, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("marshal heartbeat: %w", err)
	}

	endpoint := r.cfg.ServerURL + "/api/v1/agents/heartbeat"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(rawJSON))
	if err != nil {
		return fmt.Errorf("build heartbeat request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "ocula-agent/"+r.cfg.AgentVersion)
	if r.cfg.Token != "" {
		req.Header.Set("Authorization", "Bearer "+r.cfg.Token)
	}

	resp, err := r.client.Do(req)
	if err != nil {
		return fmt.Errorf("post heartbeat: %w", err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1024))

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("heartbeat returned HTTP %d", resp.StatusCode)
	}
	return nil
}
