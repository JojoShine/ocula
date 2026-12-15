package logsource

import (
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
)

type logFile struct {
	*os.File
	archive *gzipLog
}

func (f *logFile) ReadAt(p []byte, offset int64) (int, error) {
	if f.archive == nil {
		return f.File.ReadAt(p, offset)
	}
	return f.archive.readAt(p, offset)
}

func (f *logFile) size(info os.FileInfo) int64 {
	if f.archive != nil {
		return f.archive.size
	}
	return info.Size()
}

func (f *logFile) Close() error {
	if f.archive != nil {
		_ = f.archive.reader.Close()
	}
	return f.File.Close()
}

func (f *logFile) prepare() error {
	if f.archive == nil {
		return nil
	}
	return f.archive.validate()
}

// gzipLog addresses checkpoints by uncompressed offsets. It retains only a
// small trailing window for buffered reads and boundary fingerprints.
type gzipLog struct {
	ctx    context.Context
	file   *os.File
	reader *gzip.Reader
	size   int64
	offset int64
	window []byte
}

const gzipWindow = 8 * 1024

func openGzip(ctx context.Context, file *os.File) (*gzipLog, error) {
	archive := &gzipLog{ctx: ctx, file: file, size: -1, window: make([]byte, 0, gzipWindow)}
	if err := archive.reset(); err != nil {
		return nil, err
	}
	return archive, nil
}

func (f *gzipLog) reset() error {
	if err := f.ctx.Err(); err != nil {
		return err
	}
	if _, err := f.file.Seek(0, io.SeekStart); err != nil {
		return err
	}
	var err error
	if f.reader == nil {
		f.reader, err = gzip.NewReader(f.file)
	} else {
		err = f.reader.Reset(f.file)
	}
	if err != nil {
		return fmt.Errorf("%w: cannot open gzip archive %q: %v", errLogGap, f.file.Name(), err)
	}
	f.offset = 0
	f.window = f.window[:0]
	return nil
}

// Validate the complete stream before committing any lines from this archive.
// Counting decoded bytes also handles concatenated members and sizes over 4 GiB.
func (f *gzipLog) validate() error {
	if err := f.reset(); err != nil {
		return err
	}
	n, err := io.Copy(io.Discard, f)
	if err != nil {
		return err
	}
	f.size = n
	return f.reset()
}

func (f *gzipLog) Read(p []byte) (int, error) {
	if err := f.ctx.Err(); err != nil {
		return 0, err
	}
	n, err := f.reader.Read(p)
	if err != nil && !errors.Is(err, io.EOF) {
		return n, fmt.Errorf("%w: cannot decode gzip archive %q: %v", errLogGap, f.file.Name(), err)
	}
	return n, err
}

func (f *gzipLog) readAt(p []byte, start int64) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if start < f.offset-int64(len(f.window)) {
		if err := f.reset(); err != nil {
			return 0, err
		}
	}
	var scratch [gzipWindow]byte
	for start > f.offset {
		n, err := f.Read(scratch[:min(start-f.offset, gzipWindow)])
		f.remember(scratch[:n])
		if err != nil && !(err == io.EOF && start == f.offset) {
			return 0, err
		}
	}
	n := copy(p, f.window[len(f.window)-int(f.offset-start):])
	for n < len(p) {
		read, err := f.Read(p[n:])
		f.remember(p[n : n+read])
		n += read
		if err != nil {
			if err == io.EOF && n == len(p) {
				err = nil
			}
			return n, err
		}
	}
	return n, nil
}

func (f *gzipLog) remember(data []byte) {
	f.offset += int64(len(data))
	if len(data) >= gzipWindow {
		f.window = append(f.window[:0], data[len(data)-gzipWindow:]...)
		return
	}
	if excess := len(f.window) + len(data) - gzipWindow; excess > 0 {
		f.window = f.window[:copy(f.window, f.window[excess:])]
	}
	f.window = append(f.window, data...)
}
