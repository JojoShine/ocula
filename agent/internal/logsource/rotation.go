package logsource

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
)

var (
	errLogGap     = errors.New("log gap")
	errLogChanged = errors.New("log changed while reading")
)

type archive struct {
	path       string
	info       os.FileInfo
	sequence   int
	date       time.Time
	compressed bool
}

func retainedLogs(path string) ([]archive, error) {
	dir, base := filepath.Dir(path), filepath.Base(path)
	names, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var archives []archive
	for _, entry := range names {
		name := strings.TrimSuffix(entry.Name(), ".gz")
		entryPath := filepath.Join(dir, entry.Name())
		candidate := archive{path: entryPath, compressed: name != entry.Name()}
		switch {
		case strings.HasPrefix(name, base+"."):
			suffix := strings.TrimPrefix(name, base+".")
			number, err := strconv.Atoi(suffix)
			if err != nil || number < 0 || strconv.Itoa(number) != suffix {
				continue
			}
			candidate.sequence = number
		case strings.HasPrefix(name, base+"-"):
			suffix := strings.TrimPrefix(name, base+"-")
			layout := "20060102150405"
			if len(suffix) < 8 || len(suffix) > len(layout) || len(suffix)%2 != 0 {
				continue
			}
			date, err := time.Parse(layout[:len(suffix)], suffix)
			if err != nil {
				continue
			}
			candidate.date = date
		default:
			continue
		}
		info, err := entry.Info()
		if err != nil {
			return nil, err
		}
		if !info.Mode().IsRegular() {
			continue
		}
		candidate.info = info
		archives = append(archives, candidate)
	}
	if len(archives) == 0 {
		return archives, nil
	}
	numeric := archives[0].date.IsZero()
	for _, candidate := range archives {
		if candidate.date.IsZero() != numeric {
			return nil, fmt.Errorf("%w: mixed numbered and dated archives for %q", errLogGap, path)
		}
	}
	slices.SortFunc(archives, func(a, b archive) int {
		var order int
		if numeric {
			order = cmp.Compare(b.sequence, a.sequence)
		} else {
			order = a.date.Compare(b.date)
		}
		if order == 0 {
			// Compression can briefly leave both representations on disk.
			if a.compressed != b.compressed {
				if a.compressed {
					return 1
				}
				return -1
			}
		}
		return order
	})
	return slices.CompactFunc(archives, func(a, b archive) bool {
		return a.sequence == b.sequence && a.date.Equal(b.date)
	}), nil
}

func openLog(path string) (*logFile, os.FileInfo, error) {
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, err
	}
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		_ = file.Close()
		if err != nil {
			return nil, nil, err
		}
		return nil, nil, fmt.Errorf("not a regular access log: %q", path)
	}
	return &logFile{File: file}, info, nil
}

func (a archive) open(ctx context.Context) (*logFile, os.FileInfo, error) {
	file, info, err := openLog(a.path)
	if err != nil {
		return nil, nil, err
	}
	if !os.SameFile(info, a.info) {
		_ = file.Close()
		return nil, nil, errLogChanged
	}
	if a.compressed {
		file.archive, err = openGzip(ctx, file.File)
		if err != nil {
			_ = file.Close()
			return nil, nil, err
		}
	}
	return file, info, nil
}

// locateArchive first trusts file identity. Compression and copytruncate
// can replace the inode; in that case require a unique content match.
func locateArchive(ctx context.Context, archives []archive, pos logPosition, allowPlainCopy bool) (int, error) {
	matches := func(candidate archive) (bool, error) {
		file, info, err := candidate.open(ctx)
		if err != nil {
			return false, err
		}
		defer file.Close()
		return matchesPosition(file, info, pos)
	}
	byContent := -1
	for i, candidate := range archives {
		if identity(candidate.info) != pos.fileID {
			continue
		}
		match, err := matches(candidate)
		if err != nil || match {
			return i, err
		}
	}
	if pos.HeadBytes > 0 || pos.Fingerprint != "" {
		for i, candidate := range archives {
			if !allowPlainCopy && !candidate.compressed {
				continue
			}
			match, err := matches(candidate)
			if err != nil {
				return -1, err
			}
			if !match {
				continue
			}
			if byContent >= 0 {
				return -1, fmt.Errorf("%w: multiple retained archives match offset %d", errLogGap, pos.Offset)
			}
			byContent = i
		}
	}
	if byContent < 0 {
		return -1, fmt.Errorf("%w: cannot locate retained file %d at confirmed offset %d", errLogGap, pos.Inode, pos.Offset)
	}
	return byContent, nil
}

func recoverLog(ctx context.Context, path string, pos logPosition) (*logFile, logPosition, error) {
	active, info, err := openLog(path)
	if err != nil {
		return nil, pos, err
	}
	sameActive := identity(info) == pos.fileID
	if sameActive {
		matches, err := matchesPosition(active, info, pos)
		if err == nil && matches {
			return active, pos, nil
		}
		if err != nil {
			_ = active.Close()
			return nil, pos, err
		}
	}
	_ = active.Close()
	archives, err := retainedLogs(path)
	if err != nil {
		return nil, pos, err
	}
	index, err := locateArchive(ctx, archives, pos, sameActive)
	if err != nil {
		return nil, pos, err
	}
	file, info, err := archives[index].open(ctx)
	if err != nil {
		return nil, pos, err
	}
	if err := file.prepare(); err != nil {
		_ = file.Close()
		return nil, pos, err
	}
	// Recheck after opening and validating the chosen archive. Its filename can
	// change while logrotate is shifting the directory entries.
	matched, err := matchesPosition(file, info, pos)
	if err != nil || !matched {
		_ = file.Close()
		if err != nil {
			return nil, pos, err
		}
		return nil, pos, errLogChanged
	}
	pos.fileID = identity(info)
	return file, pos, nil
}

// nextLog advances an exhausted, retained archive in rotation order.
func nextLog(ctx context.Context, path string, current logPosition) (*logFile, logPosition, error) {
	archives, err := retainedLogs(path)
	if err != nil {
		return nil, current, err
	}
	index, err := locateArchive(ctx, archives, current, false)
	if err != nil {
		return nil, current, err
	}
	entry := archives[index]
	var file *logFile
	var info os.FileInfo
	if index+1 < len(archives) {
		next := archives[index+1]
		if entry.date.IsZero() && entry.sequence-1 != next.sequence {
			return nil, current, fmt.Errorf("%w: missing numbered archive after %q", errLogGap, entry.path)
		}
		file, info, err = next.open(ctx)
	} else {
		if entry.date.IsZero() && entry.sequence > 1 {
			return nil, current, fmt.Errorf("%w: missing numbered archive after %q", errLogGap, entry.path)
		}
		file, info, err = openLog(path)
	}
	if err != nil {
		return nil, current, err
	}
	if identity(info) == current.fileID {
		_ = file.Close()
		return nil, current, errLogChanged
	}
	pos, err := initialLogPosition(file, info, false)
	if err != nil {
		_ = file.Close()
		return nil, current, err
	}
	return file, pos, nil
}
