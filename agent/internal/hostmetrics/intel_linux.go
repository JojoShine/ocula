package hostmetrics

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
)

const (
	scanner    = "/opt/ocula-intel"
	smallLimit = 32 << 20
	largeLimit = 512 << 20
	hashRate   = 16 << 20
)

type fileKey struct {
	dev, ino uint64
	change   syscall.Timespec
}

func NewIntel(ctx context.Context) func() *IntelSnapshot {
	var result atomic.Pointer[IntelSnapshot]
	go func() {
		cache := map[fileKey]Executable{}
		for ctx.Err() == nil {
			s := processScan(ctx, "/proc", cache, time.Now())
			result.Store(s)
			delay := 2 * time.Minute
			if s.pendingLarge {
				delay = 10 * time.Second
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(delay):
			}
		}
	}()
	return func() *IntelSnapshot { return result.Swap(nil) }
}

// Only the open executable is passed to the scanner. No shell, command lines or agent environment.
func scanYara(ctx context.Context, f *os.File, lowPriority bool) ([]string, error) {
	timeout := 3
	if lowPriority {
		timeout = 12
		// A large executable can take longer than 12s under a 10% CPU quota.
		// Keep the quota and I/O priority unchanged so the result can be cached.
		if info, err := f.Stat(); err == nil && info.Size() > smallLimit {
			timeout = 60
		}
	}
	ctx, cancel := context.WithTimeout(ctx, time.Duration(timeout+2)*time.Second)
	defer cancel()
	args := []string{"/usr/bin/nice", "-n", "15", scanner + "/yara", "-a", strconv.Itoa(timeout), scanner + "/ocula.yar", "/proc/self/fd/3"}
	if lowPriority {
		if _, err := os.Stat("/usr/bin/ionice"); err == nil {
			args = append([]string{"/usr/bin/ionice", "-t", "-c", "3"}, args...)
		}
	}
	cmd := exec.CommandContext(ctx, args[0], args[1:]...)
	cmd.Env = []string{"LD_LIBRARY_PATH=" + scanner + "/lib"}
	cmd.ExtraFiles = []*os.File{f}
	b, err := cmd.Output()
	if err != nil {
		return nil, err
	}
	var matches []string
	for _, line := range strings.Split(string(b), "\n") {
		if name, _, ok := strings.Cut(line, " "); ok && strings.HasPrefix(name, "Ocula_") {
			matches = append(matches, name)
		}
	}
	return matches, nil
}

func busyHost(root string, size int64) bool {
	// Leave at least 512 MiB free even if YARA maps the entire file.
	mem, _ := os.ReadFile(filepath.Join(root, "meminfo"))
	for _, line := range strings.Split(string(mem), "\n") {
		if strings.HasPrefix(line, "MemAvailable:") {
			var kb int64
			if _, err := fmt.Sscanf(line, "MemAvailable: %d kB", &kb); err == nil && kb*1024 < size+(512<<20) {
				return true
			}
			break
		}
	}
	// Linux PSI reports the percentage of time tasks were stalled over the last 10s.
	for metric, limit := range map[string]float64{"cpu": 20, "io": 5, "memory": 1} {
		b, err := os.ReadFile(filepath.Join(root, "pressure", metric))
		if err != nil {
			continue // Older kernels may not expose PSI.
		}
		var avg float64
		if _, err := fmt.Sscanf(string(b), "some avg10=%f", &avg); err == nil && avg >= limit {
			return true
		}
	}
	return false
}

var errBusy = errors.New("large executable scan deferred")

func hashExecutable(ctx context.Context, root string, f *os.File, size int64) (string, error) {
	return hashFile(ctx, root, f, size, size > smallLimit)
}

func hashFile(ctx context.Context, root string, f *os.File, size int64, pace bool) (string, error) {
	h := sha256.New()
	if !pace {
		if _, err := io.CopyN(h, f, size); err != nil {
			return "", err
		}
	} else {
		// Pace only this reader. Do not lower the priority of the capture threads.
		buf := make([]byte, 512<<10)
		for offset := int64(0); offset < size; {
			if offset%hashRate == 0 && busyHost(root, size) {
				return "", errBusy
			}
			n := min(size-offset, int64(len(buf)))
			select {
			case <-ctx.Done():
				return "", ctx.Err()
			case <-time.After(time.Second * time.Duration(n) / hashRate):
			}
			if _, err := io.ReadFull(f, buf[:n]); err != nil {
				return "", err
			}
			h.Write(buf[:n])
			offset += n
		}
		if busyHost(root, size) {
			return "", errBusy
		}
	}
	return fmt.Sprintf("%x", h.Sum(nil)), nil
}

func processScan(ctx context.Context, root string, cache map[fileKey]Executable, now time.Time) *IntelSnapshot {
	_, err := os.Stat(scanner + "/yara")
	result := &IntelSnapshot{At: now.UnixMilli(), Yara: err == nil, Files: []Executable{}}
	dirs, err := os.ReadDir(root)
	if err != nil {
		result.Errors++
		return result
	}
	seen := map[fileKey]bool{}
	budget, smallLeft := int64(96<<20), 24
	largeBudget, largeLeft := int64(largeLimit), 3
	deferred := false
	for _, d := range dirs {
		if ctx.Err() != nil {
			return result
		}
		if _, err := strconv.Atoi(d.Name()); err != nil {
			continue
		}
		path := filepath.Join(root, d.Name(), "exe")
		target, err := os.Readlink(path)
		if err != nil {
			if !os.IsNotExist(err) {
				result.Skipped++
			}
			continue
		}
		f, err := os.Open(path)
		if err != nil {
			result.Skipped++
			continue
		}
		info, err := f.Stat()
		if err != nil || !info.Mode().IsRegular() {
			f.Close()
			result.Skipped++
			continue
		}
		st := info.Sys().(*syscall.Stat_t)
		key := fileKey{st.Dev, st.Ino, st.Ctim}
		if seen[key] {
			f.Close()
			continue
		}
		seen[key] = true
		if len(result.Files) >= 160 {
			f.Close()
			result.Skipped++
			continue
		}
		e, ok := cache[key]
		if !ok {
			size := info.Size()
			large := size > smallLimit
			if size <= 0 || size > largeLimit || (large && deferred) || (!large && (size > budget || smallLeft == 0)) {
				f.Close()
				result.Skipped++
				continue
			}
			if large {
				if largeLeft == 0 || size > largeBudget {
					result.pendingLarge = true
					f.Close()
					result.Skipped++
					continue
				}
				largeBudget -= size
				largeLeft--
			} else {
				budget -= size
				smallLeft--
			}
			sum, err := hashExecutable(ctx, root, f, size)
			if err == errBusy {
				deferred = true
				result.pendingLarge = false
				f.Close()
				result.Skipped++
				continue
			}
			result.Scanned++
			if err != nil {
				f.Close()
				result.Errors++
				continue
			}
			name := filepath.Base(target)
			if len(name) > 96 {
				name = name[:96]
			}
			e = Executable{Name: name, SHA: sum}
			if result.Yara {
				e.Matches, err = scanYara(ctx, f, large)
				if err != nil {
					result.Errors++
				}
			}
			// A long scan may race a replacement or an in-place update.
			after, statErr := os.Stat(path)
			if statErr != nil || !os.SameFile(info, after) || after.Size() != size || after.Sys().(*syscall.Stat_t).Ctim != key.change {
				f.Close()
				result.Skipped++
				continue
			}
			if err == nil {
				cache[key] = e
			}
			select {
			case <-ctx.Done():
				f.Close()
				return result
			case <-time.After(150 * time.Millisecond):
			}
		}
		f.Close()
		result.Files = append(result.Files, e)
	}
	for k := range cache {
		if !seen[k] {
			delete(cache, k)
		}
	}
	result.At = time.Now().UnixMilli()
	return result
}
