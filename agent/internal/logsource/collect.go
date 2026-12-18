package logsource

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"ocula/agent/internal/protocol"
)

const maxAccessLine = 64 * 1024

type CollectConfig struct {
	Source    protocol.LogCollection
	StateDir  string
	Namespace string
	Poll      time.Duration
	BatchSize int
}

type SendLogBatch func(context.Context, protocol.LogBatch, []protocol.IngestEvent) error

// Collect follows complete lines with a single durable, sanitized pending batch.
func Collect(ctx context.Context, cfg CollectConfig, send SendLogBatch, report func(protocol.LogCollectionStats)) error {
	if !validPath(cfg.Source.Path) || !validPath(cfg.StateDir) || send == nil {
		return errors.New("log and state directory must be absolute paths")
	}
	cfg.Source.Path = filepath.Clean(cfg.Source.Path)
	cfg.Poll = max(cfg.Poll, 5*time.Millisecond)
	cfg.BatchSize = min(max(cfg.BatchSize, 1), 100)
	if cfg.Source.NginxFormat == "" {
		cfg.Source.NginxFormat = configuredLogFormat(cfg.Source.Path)
	}
	parser, err := newAccessParser(cfg.Source)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(cfg.StateDir, 0o700); err != nil {
		return err
	}
	hash := sha256.Sum256([]byte(cfg.Namespace + "\x00" + cfg.Source.Path))
	statePath := filepath.Join(cfg.StateDir, hex.EncodeToString(hash[:])+".json")
	store, err := openCheckpoint(cfg.Source.Path, statePath)
	if err != nil {
		return err
	}
	defer store.close()

	stats := protocol.LogCollectionStats{Path: cfg.Source.Path}
	update := func(state string) {
		stats.State = state
		if report != nil {
			report(stats)
		}
	}
	update("waiting_file")
	path := cfg.Source.Path
	var file *logFile
	defer func() {
		if file != nil {
			_ = file.Close()
		}
	}()

	for ctx.Err() == nil {
		if batch := store.Pending; batch != nil {
			receipt := protocol.LogBatch{StreamID: store.StreamID, Sequence: store.Sequence + 1}
			delay := min(cfg.Poll, time.Second)
			for {
				err := send(ctx, receipt, batch.Events)
				if err == nil {
					break
				}
				var rejected interface{ Permanent() bool }
				if errors.As(err, &rejected) && rejected.Permanent() {
					return fmt.Errorf("receiver rejected batch; checkpoint retained: %w", err)
				}
				stats.Retries++
				update("retrying")
				if err := waitFor(ctx, delay); err != nil {
					return err
				}
				delay = min(delay*2, 30*time.Second)
			}
			next := store.checkpoint
			next.Sequence, next.logPosition, next.Pending = receipt.Sequence, batch.End, nil
			if err := store.save(next); err != nil {
				return err
			}
			stats.ConfirmedLines += int64(len(batch.Events))
			update("collecting")
			continue
		}

		if file == nil {
			var position logPosition
			file, position, err = openAtCheckpoint(ctx, store, cfg.Source.StartAtEnd)
			if os.IsNotExist(err) || errors.Is(err, errLogChanged) {
				update("waiting_file")
				if err := waitFor(ctx, cfg.Poll); err != nil {
					return err
				}
				continue
			}
			if err != nil {
				return err
			}
			if !store.exists || position != store.logPosition {
				next := store.checkpoint
				next.logPosition = position
				if err := store.save(next); err != nil {
					return err
				}
			}
			update("collecting")
		}

		pos := store.logPosition
		info, err := file.Stat()
		if err != nil {
			return err
		}
		if file.archive == nil {
			matches, err := matchesPosition(file, info, pos)
			if err != nil {
				return err
			}
			if !matches {
				_ = file.Close()
				file = nil
				continue
			}
		}
		active, err := os.Stat(path)
		if err != nil && !os.IsNotExist(err) {
			return err
		}
		events, end, skipped, oversized, err := readAccessBatch(ctx, parser, file, pos, file.size(info), cfg.BatchSize)
		if err != nil {
			return err
		}
		if end.Offset > pos.Offset {
			end.Fingerprint, err = fingerprint(file, end.Offset)
			if errors.Is(err, io.EOF) {
				continue
			}
			if err != nil {
				return err
			}
			if file.archive == nil {
				matches, err := matchesPosition(file, info, pos)
				if err != nil {
					return err
				}
				if !matches {
					continue
				}
			}
			if err := setLogHead(file, &end, end.Offset); err != nil {
				if errors.Is(err, io.EOF) {
					continue
				}
				return err
			}
			next := store.checkpoint
			if len(events) > 0 {
				next.Pending = &pendingLogBatch{End: end, Events: events}
			} else {
				next.logPosition = end
			}
			if err := store.save(next); err != nil {
				return err
			}
			stats.SkippedLines += skipped
			stats.ParseFailures += skipped - oversized
			stats.OversizedLines += oversized
			update("collecting")
			continue
		}

		if active != nil && !os.SameFile(active, info) {
			if err := waitFor(ctx, 2*cfg.Poll); err != nil {
				return err
			}
			latest, err := file.Stat()
			if err != nil {
				return err
			}
			if latest.Size() != info.Size() || !latest.ModTime().Equal(info.ModTime()) {
				continue
			}
			if file.size(latest) > pos.Offset {
				return fmt.Errorf("%w: unterminated line in retained rotated log", errLogGap)
			}
			rotated, position, err := nextLog(ctx, path, pos)
			if os.IsNotExist(err) || errors.Is(err, errLogChanged) {
				continue
			}
			if err != nil {
				return err
			}
			_ = file.Close()
			file = rotated
			next := store.checkpoint
			next.logPosition = position
			if err := store.save(next); err != nil {
				return err
			}
			continue
		}
		if err := waitFor(ctx, cfg.Poll); err != nil {
			return err
		}
	}
	return ctx.Err()
}

func openAtCheckpoint(ctx context.Context, store *checkpointStore, startAtEnd bool) (*logFile, logPosition, error) {
	if store.exists {
		return recoverLog(ctx, store.LogPath, store.logPosition)
	}
	file, info, err := openLog(store.LogPath)
	if err != nil {
		return nil, logPosition{}, err
	}
	pos, err := initialLogPosition(file, info, startAtEnd)
	if err != nil {
		_ = file.Close()
		return nil, pos, err
	}
	return file, pos, nil
}

func initialLogPosition(file *logFile, info os.FileInfo, startAtEnd bool) (logPosition, error) {
	pos := logPosition{fileID: identity(info)}
	if err := file.prepare(); err != nil {
		return pos, err
	}
	size := file.size(info)
	err := setLogHead(file, &pos, size)
	if err == nil && startAtEnd {
		pos.Offset = size
		pos.Fingerprint, err = fingerprint(file, pos.Offset)
	}
	if errors.Is(err, io.EOF) {
		err = errLogChanged
	}
	return pos, err
}

func readAccessBatch(ctx context.Context, parser accessParser, file io.ReaderAt, pos logPosition, size int64, limit int) ([]protocol.IngestEvent, logPosition, int64, int64, error) {
	reader := bufio.NewReader(io.NewSectionReader(file, pos.Offset, size-pos.Offset))
	var events []protocol.IngestEvent
	var skipped, oversized int64
	for lines := 0; lines < limit; lines++ {
		var line []byte
		var length int64
		for {
			if err := ctx.Err(); err != nil {
				return nil, pos, skipped, oversized, err
			}
			part, err := reader.ReadSlice('\n')
			length += int64(len(part))
			if length <= maxAccessLine {
				line = append(line, part...)
			}
			if errors.Is(err, bufio.ErrBufferFull) {
				continue
			}
			if errors.Is(err, io.EOF) {
				return events, pos, skipped, oversized, nil
			}
			if err != nil {
				return nil, pos, skipped, oversized, err
			}
			break
		}
		pos.Offset += length
		if length <= maxAccessLine {
			if event, format := parser.parse(strings.TrimSpace(string(line))); format != "" {
				events = append(events, event)
				continue
			}
		}
		if length > maxAccessLine {
			oversized++
		}
		skipped++
	}
	return events, pos, skipped, oversized, nil
}

func waitFor(ctx context.Context, delay time.Duration) error {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func CollectionFailure(err error) string {
	if errors.Is(err, errLogGap) {
		return "gap"
	}
	return "error"
}
