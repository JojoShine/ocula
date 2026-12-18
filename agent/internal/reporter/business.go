package reporter

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"ocula/agent/internal/protocol"
)

// Only send the requested packet or projected fields for the exact batch entries the console
// has accepted as risk evidence or a scoped, rate-limited sample. Never replay a successful batch.
func (r *Reporter) sendBusiness(ctx context.Context, body io.Reader, events []protocol.IngestEvent) error {
	var reply struct {
		OK              bool `json:"ok"`
		Accepted        int  `json:"accepted"`
		PassiveAccepted int  `json:"passiveAccepted"`
		Business        []struct {
			Index  int    `json:"index"`
			Packet bool   `json:"packet"`
			ID     string `json:"id"`
		} `json:"business"`
	}
	if err := json.NewDecoder(io.LimitReader(body, 64<<10)).Decode(&reply); err != nil || !reply.OK || reply.Accepted != len(events) {
		return fmt.Errorf("invalid batch receipt")
	}
	if r.cfg.Reporting != nil {
		submitted := 0
		for _, e := range events {
			if e.PassiveHTTP != nil {
				submitted++
			}
		}
		if reply.PassiveAccepted < 0 || reply.PassiveAccepted > submitted {
			return fmt.Errorf("invalid passive receipt")
		}
		if submitted > reply.PassiveAccepted {
			r.reportErrors.Add(1)
		}
		if reply.PassiveAccepted > 0 {
			r.passiveCount.Add(int64(reply.PassiveAccepted))
			r.lastPassive.Store(time.Now().UnixMilli())
		}
	}
	if len(reply.Business) == 0 {
		return nil
	}
	if !strings.HasPrefix(r.cfg.ServerURL, "https://") || r.cfg.Mode != protocol.ModeUnified || r.cfg.Token == "" {
		return fmt.Errorf("business evidence requires authenticated unified HTTPS")
	}
	type attachment struct {
		ID       string                     `json:"id"`
		Snapshot *protocol.BusinessSnapshot `json:"snapshot,omitempty"`
		Packet   *protocol.RiskPacket       `json:"packet,omitempty"`
	}
	events = r.authorizedEvents(events)
	entries := make([]attachment, 0, len(reply.Business))
	seen := make(map[string]bool)
	for _, item := range reply.Business {
		if item.Index < 0 || item.Index >= len(events) || len(item.ID) == 0 || len(item.ID) > 64 || seen[item.ID] || len(entries) >= 100 {
			return fmt.Errorf("invalid evidence reference")
		}
		event := events[item.Index]
		entry := attachment{ID: item.ID}
		if strings.HasPrefix(item.ID, "sample_") && (!event.SampleReady || !item.Packet) {
			return fmt.Errorf("invalid sample reference")
		}
		if item.Packet && event.HasPacket && event.Packet != nil {
			entry.Packet = event.Packet
		} else if !item.Packet && event.HasBusiness && event.Business != nil {
			entry.Snapshot = event.Business
		} else {
			return fmt.Errorf("missing evidence candidate")
		}
		seen[item.ID] = true
		entries = append(entries, entry)
	}
	buf, err := json.Marshal(struct {
		Evidence []attachment `json:"businessEvidence"`
	}{entries})
	if err != nil {
		return fmt.Errorf("invalid business fields")
	}
	req, err := http.NewRequestWithContext(ctx, "POST", r.cfg.ServerURL+"/api/v1/ingest/batch", bytes.NewReader(buf))
	if err != nil {
		return fmt.Errorf("invalid evidence endpoint")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+r.cfg.Token)
	client := *r.client
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("business evidence delivery failed")
	}
	defer resp.Body.Close()
	var ack struct {
		Stored int `json:"stored"`
	}
	if resp.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&ack) != nil || ack.Stored != len(entries) {
		return fmt.Errorf("incomplete evidence receipt (HTTP %d)", resp.StatusCode)
	}
	for _, entry := range entries {
		if entry.Packet != nil {
			r.packetCount.Add(1)
			r.lastPacket.Store(time.Now().UnixMilli())
		}
	}
	return nil
}
