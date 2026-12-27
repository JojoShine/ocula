package hostmetrics

import (
	"bytes"
	"context"
	"encoding/binary"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const oPath = 0x200000 // Linux O_PATH, not exported by syscall on amd64

func fdPath(fd int) string { return "/proc/self/fd/" + strconv.Itoa(fd) }

// Pin the inode without opening devices or following symlinks in writable directories.
func landedFile(ctx context.Context, dir int, name string, budget *int64, yara bool) (Executable, error) {
	var e Executable
	if name == "" || name == "." || name == ".." || strings.Contains(name, "/") {
		return e, nil
	}
	fd, err := syscall.Openat(dir, name, oPath|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return e, nil
	}
	defer syscall.Close(fd)
	var before, after syscall.Stat_t
	if syscall.Fstat(fd, &before) != nil || before.Mode&syscall.S_IFMT != syscall.S_IFREG || before.Nlink != 1 || before.Size <= 0 || before.Size > smallLimit || before.Size > *budget {
		return e, nil
	}
	*budget -= before.Size
	f, err := os.Open(fdPath(fd))
	if err != nil {
		return e, err
	}
	defer f.Close()
	sum, err := hashFile(ctx, "/proc", f, before.Size, true)
	if err == errBusy {
		return e, nil
	}
	if err != nil {
		return e, err
	}
	clean := []rune(strings.Map(func(r rune) rune {
		if r < 32 || r == 127 {
			return '_'
		}
		return r
	}, name))
	// Keep UTF-16 length within the receiver's 96-unit name bound.
	e = Executable{Name: string(clean[:min(len(clean), 48)]), SHA: sum}
	if yara {
		e.Matches, err = scanYara(ctx, f, true)
	}
	if syscall.Fstat(fd, &after) != nil || before.Ctim != after.Ctim || after.Nlink != 1 {
		return Executable{}, nil
	}
	return e, err
}

func NewLanding(ctx context.Context, paths string) func() *LandingSnapshot {
	if paths == "" {
		return nil
	}
	var mu sync.Mutex
	var s LandingSnapshot
	_, err := os.Stat(scanner + "/yara")
	s.Yara = err == nil
	fd, err := syscall.InotifyInit1(syscall.IN_CLOEXEC | syscall.IN_NONBLOCK)
	if err != nil {
		s.Errors++
	} else {
		dirs := map[int]int{}
		for _, path := range filepath.SplitList(paths) {
			if !filepath.IsAbs(path) || filepath.Clean(path) == "/" {
				s.Errors++
				continue
			}
			d, err := syscall.Open(path, syscall.O_DIRECTORY|oPath|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
			if err != nil {
				s.Errors++
				continue
			}
			wd, err := syscall.InotifyAddWatch(fd, fdPath(d), syscall.IN_CLOSE_WRITE|syscall.IN_MOVED_TO|syscall.IN_MOVE_SELF|syscall.IN_ONLYDIR)
			if _, exists := dirs[wd]; err != nil || exists {
				syscall.Close(d)
				s.Errors++
				continue
			}
			dirs[wd] = d
		}
		s.Watched = len(dirs)
		go func() {
			defer syscall.Close(fd)
			defer func() {
				for _, d := range dirs {
					syscall.Close(d)
				}
			}()
			tick := time.NewTicker(5 * time.Second)
			defer tick.Stop()
			buf := make([]byte, 64<<10)
			for {
				select {
				case <-ctx.Done():
					return
				case <-tick.C:
				}
				n, err := syscall.Read(fd, buf)
				if err == syscall.EAGAIN {
					continue
				}
				if err != nil {
					mu.Lock()
					s.Errors++
					mu.Unlock()
					continue
				}
				budget, left := int64(smallLimit), 4
				for off := 0; off+syscall.SizeofInotifyEvent <= n && ctx.Err() == nil; {
					b := buf[off:n]
					wd := int(binary.NativeEndian.Uint32(b))
					mask := binary.NativeEndian.Uint32(b[4:])
					end := syscall.SizeofInotifyEvent + int(binary.NativeEndian.Uint32(b[12:]))
					if end > len(b) {
						break
					}
					off += end
					d, ok := dirs[wd]
					if mask&syscall.IN_Q_OVERFLOW != 0 {
						mu.Lock()
						s.Errors++
						mu.Unlock()
						continue
					}
					if !ok {
						continue
					}
					if mask&(syscall.IN_MOVE_SELF|syscall.IN_IGNORED) != 0 {
						delete(dirs, wd)
						syscall.Close(d)
						mu.Lock()
						s.Watched--
						s.Errors++
						mu.Unlock()
						continue
					}
					if mask&syscall.IN_ISDIR != 0 {
						continue
					}
					name := string(bytes.TrimRight(b[syscall.SizeofInotifyEvent:end], "\x00"))
					var e Executable
					var scanErr error
					if left > 0 && budget > 0 {
						// Vanished temporary names must not crowd out stable uploads.
						before := budget
						e, scanErr = landedFile(ctx, d, name, &budget, s.Yara)
						if budget < before {
							left--
						}
					}
					mu.Lock()
					if scanErr != nil {
						s.Errors++
					}
					if e.SHA == "" || len(s.Files) >= 32 {
						s.Skipped++
					} else {
						s.Scanned++
						s.Files = append(s.Files, e)
					}
					mu.Unlock()
				}
			}
		}()
	}
	return func() *LandingSnapshot {
		mu.Lock()
		defer mu.Unlock()
		out := s
		out.At = time.Now().UnixMilli()
		if out.Files == nil {
			out.Files = []Executable{}
		}
		s.Files = nil
		return &out
	}
}
