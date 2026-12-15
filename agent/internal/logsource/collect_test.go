package logsource

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"ocula/agent/internal/protocol"
)

func TestCollectRestartsWithUnconfirmedBatchAcrossRotations(t *testing.T) {
	dir := t.TempDir()
	config := CollectConfig{Source: protocol.LogCollection{Path: filepath.Join(dir, "access.log"), Host: "example.test"},
		StateDir: dir, Poll: 5 * time.Millisecond, BatchSize: 2}
	writeLines := func(path string, start, end int) {
		t.Helper()
		f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY|os.O_CREATE, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		for number := start; number <= end; number++ {
			_, err = fmt.Fprintf(f, `192.0.2.1 - - [08/Dec/2026:14:00:00 +0000] "GET /health?token=synthetic HTTP/1.1" 200 %d "-" "-"`+"\n", number)
			if err != nil {
				t.Fatal(err)
			}
		}
	}
	rename := func(from, to string) {
		t.Helper()
		if err := os.Rename(from, to); err != nil {
			t.Fatal(err)
		}
	}
	writeLines(config.Source.Path, 1, 3)
	seen := make(map[protocol.LogBatch]bool)
	var received []int
	var attempts int
	var retry protocol.LogBatch
	send := func(batch protocol.LogBatch, events []protocol.IngestEvent) {
		if seen[batch] {
			return
		}
		seen[batch] = true
		for _, event := range events {
			if event.RawPath != "/health" || event.Host != "example.test" || event.SourceIP != "" || event.EphemeralRaw != nil {
				t.Errorf("unexpected event metadata: %+v", event)
			}
			received = append(received, event.ResponseBytes)
		}
	}
	ctx, stop := context.WithTimeout(context.Background(), time.Second)
	err := Collect(ctx, config, func(_ context.Context, batch protocol.LogBatch, events []protocol.IngestEvent) error {
		attempts++
		retry = batch
		send(batch, events) // The receiver commits, but its acknowledgment never reaches the Agent.
		if attempts == 2 {
			stop()
		}
		return fmt.Errorf("link down")
	}, nil)
	stop()
	if err != context.Canceled || attempts != 2 {
		t.Fatalf("expected two failed sends and cancellation, got %v after %d attempts", err, attempts)
	}

	rename(config.Source.Path, config.Source.Path+".1")
	writeLines(config.Source.Path, 4, 6)
	rename(config.Source.Path+".1", config.Source.Path+".2")
	rename(config.Source.Path, config.Source.Path+".1")
	writeLines(config.Source.Path, 7, 10)

	ctx, stop = context.WithTimeout(context.Background(), time.Second)
	defer stop()
	first := true
	err = Collect(ctx, config, func(_ context.Context, batch protocol.LogBatch, events []protocol.IngestEvent) error {
		if first && batch != retry {
			t.Errorf("restarted with a different unconfirmed batch: %+v vs %+v", batch, retry)
		}
		first = false
		send(batch, events)
		if len(received) == 10 {
			stop()
		}
		return nil
	}, nil)
	if err != context.Canceled || !reflect.DeepEqual(received, []int{1, 2, 3, 4, 5, 6, 7, 8, 9, 10}) {
		t.Fatalf("expected 10 unique rows in order, got %v, err %v", received, err)
	}
}

func TestCollectReportsMissingArchiveWithoutSkippingAhead(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "access.log")
	row := `192.0.2.4 - - [08/Dec/2026:14:00:00 +0000] "GET /backlog HTTP/1.1" 200 1 "-" "-"` + "\n"
	writeFixture(t, path, row+row)
	cfg := CollectConfig{Source: protocol.LogCollection{Path: path}, StateDir: dir, Poll: 5 * time.Millisecond, BatchSize: 1}
	ctx, stop := context.WithTimeout(context.Background(), time.Second)
	err := Collect(ctx, cfg, func(context.Context, protocol.LogBatch, []protocol.IngestEvent) error {
		stop()
		return nil
	}, nil)
	stop()
	if err != context.Canceled {
		t.Fatalf("stop before rotation: %v", err)
	}
	if err := os.Rename(path, path+".1"); err != nil {
		t.Fatal(err)
	}
	writeFixture(t, path, row)
	if err := os.Remove(path + ".1"); err != nil {
		t.Fatal(err)
	}
	ctx, stop = context.WithTimeout(context.Background(), time.Second)
	defer stop()
	err = Collect(ctx, cfg, func(context.Context, protocol.LogBatch, []protocol.IngestEvent) error {
		t.Error("must not start at the new file when an unread archive is missing")
		return nil
	}, nil)
	if CollectionFailure(err) != "gap" {
		t.Fatalf("expected a reported gap, got %v", err)
	}
}

func TestCollectResumesFromRetainedCopyAfterTruncation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "access.log")
	line := func(n int) string {
		return fmt.Sprintf(`192.0.2.1 - - [08/Dec/2026:14:00:00 +0000] "GET /health HTTP/1.1" 200 %d "-" "-"`+"\n", n)
	}
	writeFixture(t, path, line(1)+line(2))
	cfg := CollectConfig{Source: protocol.LogCollection{Path: path}, StateDir: dir, Poll: 5 * time.Millisecond, BatchSize: 1}
	ctx, stop := context.WithTimeout(context.Background(), time.Second)
	err := Collect(ctx, cfg, func(context.Context, protocol.LogBatch, []protocol.IngestEvent) error {
		stop()
		return nil
	}, nil)
	stop()
	if err != context.Canceled {
		t.Fatalf("stop before truncate: %v", err)
	}

	writeFixture(t, path+".1", line(1)+line(2)+line(3))
	writeFixture(t, path, line(4)+line(5)+line(6))
	ctx, stop = context.WithTimeout(context.Background(), time.Second)
	defer stop()
	var received []int
	err = Collect(ctx, cfg, func(_ context.Context, _ protocol.LogBatch, events []protocol.IngestEvent) error {
		received = append(received, events[0].ResponseBytes)
		if len(received) == 5 {
			stop()
		}
		return nil
	}, nil)
	if err != context.Canceled || !reflect.DeepEqual(received, []int{2, 3, 4, 5, 6}) {
		t.Fatalf("expected retained copy followed by new file; got %v, err %v", received, err)
	}
}
