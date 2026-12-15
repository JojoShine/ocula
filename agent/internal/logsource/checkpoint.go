package logsource

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"

	"ocula/agent/internal/protocol"
)

// A checkpoint contains file identity, the last confirmed byte, and a digest
// of the preceding bytes to detect an in-place truncate followed by regrowth.
type fileID struct {
	Device uint64 `json:"device"`
	Inode  uint64 `json:"inode"`
}

type logPosition struct {
	fileID
	Offset      int64  `json:"offset"`
	Fingerprint string `json:"fingerprint,omitempty"`
	HeadBytes   int64  `json:"headBytes,omitempty"`
	HeadDigest  string `json:"headDigest,omitempty"`
}

type checkpoint struct {
	LogPath  string           `json:"logPath"`
	StreamID string           `json:"streamId"`
	Sequence int              `json:"sequence"`
	Pending  *pendingLogBatch `json:"pending,omitempty"`
	logPosition
}

type pendingLogBatch struct {
	End    logPosition            `json:"end"`
	Events []protocol.IngestEvent `json:"events"`
}

type checkpointStore struct {
	path string
	lock *os.File
	checkpoint
	exists bool
}

func openCheckpoint(logPath, statePath string) (*checkpointStore, error) {
	logPath, err := filepath.Abs(logPath)
	if err != nil {
		return nil, err
	}
	store := &checkpointStore{checkpoint: checkpoint{LogPath: logPath}}
	store.path, err = filepath.Abs(statePath)
	if err != nil {
		return nil, err
	}
	if store.path == logPath || store.path+".lock" == logPath {
		return nil, fmt.Errorf("checkpoint and lock must be separate from the access log")
	}
	store.lock, err = os.OpenFile(store.path+".lock", os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open checkpoint lock: %w", err)
	}
	if err := syscall.Flock(int(store.lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		store.close()
		return nil, fmt.Errorf("lock checkpoint %q: %w", store.path, err)
	}
	state, err := os.OpenFile(store.path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if os.IsNotExist(err) {
		var id [16]byte
		if _, err := rand.Read(id[:]); err != nil {
			store.close()
			return nil, err
		}
		store.StreamID = hex.EncodeToString(id[:])
		return store, nil
	}
	if err != nil {
		store.close()
		return nil, fmt.Errorf("open checkpoint: %w", err)
	}
	defer state.Close()
	info, err := state.Stat()
	if err != nil || !info.Mode().IsRegular() {
		store.close()
		return nil, fmt.Errorf("checkpoint %q must be a regular file", store.path)
	}
	const maxCheckpointSize = 2 * 1024 * 1024
	body, err := io.ReadAll(io.LimitReader(state, maxCheckpointSize+1))
	if err != nil || len(body) > maxCheckpointSize {
		store.close()
		return nil, fmt.Errorf("cannot read checkpoint %q", store.path)
	}
	var saved checkpoint
	if err := json.Unmarshal(body, &saved); err != nil || saved.LogPath != logPath || !validCheckpoint(saved) {
		store.close()
		return nil, fmt.Errorf("invalid checkpoint %q for log %q", store.path, logPath)
	}
	store.checkpoint = saved
	store.exists = true
	return store, nil
}

func validCheckpoint(saved checkpoint) bool {
	id, err := hex.DecodeString(saved.StreamID)
	if err != nil || len(id) != 16 || saved.Sequence < 0 || saved.Inode == 0 ||
		!validCheckpointPosition(saved.logPosition) {
		return false
	}
	return saved.Pending == nil || (len(saved.Pending.Events) > 0 && len(saved.Pending.Events) <= 100 &&
		saved.Pending.End.fileID == saved.fileID && saved.Pending.End.Offset > saved.Offset &&
		validCheckpointPosition(saved.Pending.End))
}

const logHeadLimit = 4096

func validCheckpointPosition(pos logPosition) bool {
	if pos.HeadBytes != 0 || pos.HeadDigest != "" {
		if pos.HeadBytes < 1 || pos.HeadBytes > logHeadLimit || !validDigest(pos.HeadDigest) {
			return false
		}
	}
	if pos.Offset == 0 {
		return pos.Fingerprint == ""
	}
	return pos.Offset > 0 && validDigest(pos.Fingerprint)
}

func validDigest(value string) bool {
	digest, err := hex.DecodeString(value)
	return err == nil && len(digest) == sha256.Size
}

func (s *checkpointStore) close() {
	if s.lock != nil {
		_ = s.lock.Close()
	}
}

func (s *checkpointStore) save(next checkpoint) error {
	if err := writeCheckpoint(s.path, next); err != nil {
		return fmt.Errorf("persist checkpoint %q: %w", s.path, err)
	}
	s.checkpoint = next
	s.exists = true
	return nil
}

func writeCheckpoint(path string, next checkpoint) error {
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer dir.Close()
	tmp, err := os.CreateTemp(dir.Name(), ".ocula-position-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := json.NewEncoder(tmp).Encode(next); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return err
	}
	return dir.Sync()
}

func identity(info os.FileInfo) fileID {
	stat := info.Sys().(*syscall.Stat_t)
	return fileID{Device: uint64(stat.Dev), Inode: uint64(stat.Ino)}
}

func fingerprint(f io.ReaderAt, offset int64) (string, error) {
	length := min(offset, 128)
	return digestRange(f, offset-length, length)
}

func digestRange(f io.ReaderAt, start, length int64) (string, error) {
	if length == 0 {
		return "", nil
	}
	var buffer [logHeadLimit]byte
	if _, err := f.ReadAt(buffer[:length], start); err != nil {
		return "", err
	}
	sum := sha256.Sum256(buffer[:length])
	return hex.EncodeToString(sum[:]), nil
}

func setLogHead(file io.ReaderAt, pos *logPosition, length int64) error {
	if pos.HeadBytes > 0 || length == 0 {
		return nil
	}
	length = min(length, logHeadLimit)
	digest, err := digestRange(file, 0, length)
	if err != nil {
		return err
	}
	pos.HeadBytes, pos.HeadDigest = length, digest
	return nil
}

func matchesPosition(f *logFile, info os.FileInfo, pos logPosition) (bool, error) {
	size := f.size(info)
	if size >= 0 && size < max(pos.Offset, pos.HeadBytes) {
		return false, nil
	}
	if pos.HeadBytes > 0 {
		digest, err := digestRange(f, 0, pos.HeadBytes)
		if errors.Is(err, io.EOF) {
			return false, nil
		}
		if err != nil || digest != pos.HeadDigest {
			return false, err
		}
	}
	mark, err := fingerprint(f, pos.Offset)
	if errors.Is(err, io.EOF) {
		return false, nil
	}
	return err == nil && mark == pos.Fingerprint, err
}
