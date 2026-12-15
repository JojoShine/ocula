package logsource

import (
	"compress/gzip"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"ocula/agent/internal/protocol"
)

func accessRows(first, last int) string {
	var rows strings.Builder
	for i := first; i <= last; i++ {
		fmt.Fprintf(&rows, `192.0.2.1 - - [08/Dec/2026:12:00:00 +0800] "GET /log-test HTTP/1.1" 200 %d "-" "-"`+"\n", i)
	}
	return rows.String()
}

func compressFixture(t *testing.T, path, body string) {
	t.Helper()
	file, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	writer := gzip.NewWriter(file)
	if _, err = writer.Write([]byte(body)); err != nil {
		t.Fatal(err)
	}
	if err = writer.Close(); err != nil {
		t.Fatal(err)
	}
	if err = file.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestCompressedRotationsResumeAfterLostAckAndRestart(t *testing.T) {
	for _, dates := range []bool{false, true} {
		t.Run(fmt.Sprintf("dateext=%t", dates), func(t *testing.T) {
			cfg := rotatedConfig(t)
			path := cfg.Source.Path
			writeFixture(t, path, accessRows(1, 11))
			seen := make(map[protocol.LogBatch]bool)
			var got []int
			receive := func(batch protocol.LogBatch, events []protocol.IngestEvent) {
				if seen[batch] {
					return
				}
				seen[batch] = true
				for _, event := range events {
					got = append(got, event.ResponseBytes)
				}
			}

			ctx, stop := context.WithTimeout(context.Background(), 2*time.Second)
			first := true
			err := Collect(ctx, cfg, func(_ context.Context, batch protocol.LogBatch, events []protocol.IngestEvent) error {
				receive(batch, events)
				if first {
					first = false
					return nil
				}
				stop()
				return fmt.Errorf("ack lost")
			}, nil)
			stop()
			if err != context.Canceled {
				t.Fatalf("first collect: %v", err)
			}

			old, newer := path+".2.gz", path+".1.gz"
			if dates {
				old, newer = path+"-20261207.gz", path+"-20261208.gz"
			}
			compressFixture(t, old, accessRows(1, 11))
			compressFixture(t, newer, accessRows(12, 20))
			if err := os.Rename(path, path+".previous-test-file"); err != nil {
				t.Fatal(err)
			}
			writeFixture(t, path, accessRows(21, 30))

			for _, until := range []int{10, 30} {
				ctx, stop = context.WithTimeout(context.Background(), 2*time.Second)
				err = Collect(ctx, cfg, func(_ context.Context, batch protocol.LogBatch, events []protocol.IngestEvent) error {
					receive(batch, events)
					if len(got) >= until {
						stop()
					}
					return nil
				}, nil)
				stop()
				if err != context.Canceled || len(got) < until {
					t.Fatalf("resume at target %d: received %v, err %v", until, got, err)
				}
			}
			want := make([]int, 30)
			for i := range want {
				want[i] = i + 1
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("got %v instead of %v", got, want)
			}
		})
	}
}

func rotatedConfig(t *testing.T) CollectConfig {
	t.Helper()
	dir := t.TempDir()
	return CollectConfig{Source: protocol.LogCollection{Path: filepath.Join(dir, "access.log")},
		StateDir: dir, BatchSize: 3, Poll: 5 * time.Millisecond}
}

func TestCorruptCompressedRotationDoesNotSkipToActiveFile(t *testing.T) {
	cfg := rotatedConfig(t)
	path := cfg.Source.Path
	writeFixture(t, path, accessRows(1, 9))
	ctx, stop := context.WithTimeout(context.Background(), 2*time.Second)
	err := Collect(ctx, cfg, func(context.Context, protocol.LogBatch, []protocol.IngestEvent) error {
		stop()
		return nil
	}, nil)
	stop()
	if err != context.Canceled {
		t.Fatalf("first collect: %v", err)
	}

	archive := path + ".1.gz"
	compressFixture(t, archive, accessRows(1, 9))
	body, err := os.ReadFile(archive)
	if err != nil {
		t.Fatal(err)
	}
	body[len(body)-8] ^= 1 // Corrupt the checksum and leave the decoded lines intact.
	if err := os.WriteFile(archive, body, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path, path+".previous-test-file"); err != nil {
		t.Fatal(err)
	}
	writeFixture(t, path, accessRows(10, 12))
	ctx, stop = context.WithTimeout(context.Background(), 2*time.Second)
	defer stop()
	err = Collect(ctx, cfg, func(context.Context, protocol.LogBatch, []protocol.IngestEvent) error {
		t.Error("cannot confirm bytes from a corrupt archive or skip to the active file")
		return nil
	}, nil)
	if CollectionFailure(err) != "gap" {
		t.Fatalf("expected a gap for archive corruption, got %v", err)
	}
}

func TestCompressedCopytruncateResumesFromArchive(t *testing.T) {
	cfg := rotatedConfig(t)
	path := cfg.Source.Path
	writeFixture(t, path, accessRows(1, 9))
	ctx, stop := context.WithTimeout(context.Background(), 2*time.Second)
	err := Collect(ctx, cfg, func(context.Context, protocol.LogBatch, []protocol.IngestEvent) error {
		stop()
		return nil
	}, nil)
	stop()
	if err != context.Canceled {
		t.Fatalf("first collect: %v", err)
	}

	compressFixture(t, path+".1.gz", accessRows(1, 9))
	writeFixture(t, path, accessRows(10, 16)) // Truncate in place without changing the active inode.
	ctx, stop = context.WithTimeout(context.Background(), 2*time.Second)
	defer stop()
	var got []int
	err = Collect(ctx, cfg, func(_ context.Context, _ protocol.LogBatch, events []protocol.IngestEvent) error {
		for _, event := range events {
			got = append(got, event.ResponseBytes)
		}
		if len(got) >= 13 {
			stop()
		}
		return nil
	}, nil)
	want := []int{4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	if err != context.Canceled || !reflect.DeepEqual(got, want) {
		t.Fatalf("resumed with %v, want %v; err %v", got, want, err)
	}
}

func TestAmbiguousCompressedCheckpointKeepsPosition(t *testing.T) {
	cfg := rotatedConfig(t)
	path := cfg.Source.Path
	writeFixture(t, path, accessRows(1, 9))
	ctx, stop := context.WithTimeout(context.Background(), 2*time.Second)
	err := Collect(ctx, cfg, func(context.Context, protocol.LogBatch, []protocol.IngestEvent) error {
		stop()
		return nil
	}, nil)
	stop()
	if err != context.Canceled {
		t.Fatalf("first collect: %v", err)
	}

	compressFixture(t, path+".1.gz", accessRows(1, 9))
	compressFixture(t, path+".2.gz", accessRows(1, 9))
	if err := os.Rename(path, path+".previous-test-file"); err != nil {
		t.Fatal(err)
	}
	writeFixture(t, path, accessRows(10, 12))

	ctx, stop = context.WithTimeout(context.Background(), 2*time.Second)
	defer stop()
	err = Collect(ctx, cfg, func(context.Context, protocol.LogBatch, []protocol.IngestEvent) error {
		t.Error("must not choose between indistinguishable archives")
		return nil
	}, nil)
	if CollectionFailure(err) != "gap" || !strings.Contains(err.Error(), "multiple retained archives") {
		t.Fatalf("expected a reported ambiguity, got %v", err)
	}
}
