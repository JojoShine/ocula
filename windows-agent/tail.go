package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

type receipt struct {
	ID  string `json:"streamId"`
	Seq int    `json:"sequence"`
}
type cursor struct {
	File            string
	Offset, Pending int64
	Fields          []string
	Batch           receipt
}

func (c cursor) save(path string) error {
	data, err := json.Marshal(c)
	if err != nil {
		return err
	}
	if err = os.WriteFile(path+".tmp", data, 0600); err != nil {
		return err
	}
	return os.Rename(path+".tmp", path)
}

// Persist boundaries before POST. Retries reconstruct the exact batch and
// reuse its receipt even if IIS has appended more lines or the service restarts.
func (a *agent) collect(ctx context.Context, s source) error {
	root, files, err := a.site(s.Path)
	if err != nil {
		return err
	}
	defer root.Close()
	state := filepath.Join(a.stateDir, strings.TrimPrefix(s.Path, "/iis/")+".json")
	data, err := os.ReadFile(state)
	var c cursor
	first := os.IsNotExist(err)
	if first {
		var id [16]byte
		rand.Read(id[:])
		c = cursor{File: files[len(files)-1], Batch: receipt{hex.EncodeToString(id[:]), 1}}
	} else if err != nil {
		return err
	} else if json.Unmarshal(data, &c) != nil || c.Offset < 0 || c.Pending < 0 || c.Batch.Seq < 1 {
		return errors.New("invalid IIS checkpoint")
	}
	index := slices.Index(files, c.File)
	if index < 0 {
		return errors.New("IIS checkpoint file missing")
	}
	f, err := root.Open(c.File)
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() < max(c.Offset, c.Pending) {
		return errors.New("IIS file unavailable or truncated")
	}
	if first {
		if s.StartAtEnd {
			c.Offset = info.Size()
			c.Fields = header(f)
		}
		if err = c.save(state); err != nil {
			return err
		}
	}
	end := info.Size()
	if c.Pending != 0 {
		end = c.Pending
	}
	if c.Offset == end {
		if index+1 < len(files) {
			c.File, c.Offset, c.Fields = files[index+1], 0, nil
			return c.save(state)
		}
		return nil
	}
	next := c
	reader := bufio.NewReaderSize(io.NewSectionReader(f, c.Offset, min(end-c.Offset, 1024*1024)), 65536)
	var events []object
	skipped := 0
	for len(events) < 100 && next.Offset-c.Offset < 512*1024 {
		line, err := reader.ReadString('\n')
		if err == io.EOF {
			if len(line) >= 512*1024 {
				return errors.New("oversized IIS record")
			}
			break
		}
		if err != nil {
			return err
		}
		next.Offset += int64(len(line))
		if fields, ok := strings.CutPrefix(line, "#Fields:"); ok {
			next.Fields = strings.Fields(fields)
			continue
		}
		if strings.HasPrefix(line, "#") || strings.TrimSpace(line) == "" {
			continue
		}
		if event := parseRow(next.Fields, line, s.Host); event != nil {
			events = append(events, event)
		} else {
			skipped++
		}
	}
	if c.Pending != 0 && (next.Offset != c.Pending || len(events) == 0) {
		return errors.New("pending IIS batch changed")
	}
	if len(events) > 0 {
		c.Pending = next.Offset
		if err = c.save(state); err != nil {
			return err
		}
		ack, err := a.post(ctx, "ingest/batch", object{"mode": "unified", "agentVersion": version, "logBatch": c.Batch, "events": events})
		if err != nil {
			return err
		}
		if ack.LogBatch != c.Batch || ack.Accepted != len(events) {
			return errors.New("invalid IIS receipt")
		}
		next.Batch.Seq++
		next.Pending = 0
	}
	if next.Offset != c.Offset {
		if err = next.save(state); err != nil {
			return err
		}
		a.confirmed += len(events)
		a.skipped += skipped
	}
	return nil
}
