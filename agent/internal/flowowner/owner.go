// Package flowowner resolves only socket inode numbers to short process names.
package flowowner

import (
	"encoding/json"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const Socket = "/run/ocula-flow-owner.sock"
const maxSockets = 2048

type Names map[uint64]string

func valid(s string) bool {
	return len(s) > 0 && len(s) <= 32 && strings.Trim(s, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.+-") == ""
}

// Lookup uses the optional local service only while process attribution is
// enabled by the caller. An absent service leaves ordinary installations local.
func Lookup(ids []uint64, until time.Time) Names {
	if len(ids) == 0 || len(ids) > maxSockets || !time.Now().Before(until) {
		return nil
	}
	if s, err := os.Lstat(Socket); err == nil && s.Mode()&os.ModeSocket != 0 && s.Mode().Perm() == 0600 {
		if names, err := request(Socket, ids, until); err == nil {
			return names
		}
	}
	return scan(ids, until)
}

func request(path string, ids []uint64, until time.Time) (Names, error) {
	conn, err := (&net.Dialer{Deadline: until}).Dial("unix", path)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if err = conn.SetDeadline(until); err != nil {
		return nil, err
	}
	if err = json.NewEncoder(conn).Encode(ids); err != nil {
		return nil, err
	}
	var result Names
	if err = json.NewDecoder(io.LimitReader(conn, 128*1024)).Decode(&result); err != nil {
		return nil, err
	}
	for id, name := range result {
		if !valid(name) {
			result[id] = ""
		}
	}
	return result, nil
}

// Serve accepts no paths, PIDs or commands. The systemd listener and the
// executable check in the caller restrict clients before decoding the request.
func Serve(c net.Conn) error {
	if err := c.SetDeadline(time.Now().Add(45 * time.Millisecond)); err != nil {
		return err
	}
	var ids []uint64
	if err := json.NewDecoder(io.LimitReader(c, 48*1024)).Decode(&ids); err != nil {
		return err
	}
	if len(ids) == 0 || len(ids) > maxSockets {
		return nil
	}
	return json.NewEncoder(c).Encode(scan(ids, time.Now().Add(14*time.Millisecond)))
}

func scan(ids []uint64, until time.Time) Names {
	wanted := make(map[uint64]bool, len(ids))
	for _, id := range ids {
		if id != 0 {
			wanted[id] = true
		}
	}
	found := Names{}
	if len(wanted) == 0 {
		return found
	}
	root, err := os.Open("/proc")
	if err != nil {
		return nil
	}
	defer root.Close()
	pids, _ := root.Readdirnames(2048)
	for _, pid := range pids {
		if time.Now().After(until) {
			break
		}
		if _, err := strconv.ParseUint(pid, 10, 32); err != nil {
			continue
		}
		base := "/proc/" + pid + "/"
		fd, err := os.Open(base + "fd")
		if err != nil {
			continue
		}
		files, _ := fd.Readdirnames(2048)
		fd.Close()
		for _, file := range files {
			if time.Now().After(until) {
				break
			}
			// Stat only. Never open a descriptor, inspect its contents or export its path.
			var st syscall.Stat_t
			if syscall.Stat(base+"fd/"+file, &st) != nil || st.Mode&syscall.S_IFMT != syscall.S_IFSOCK || !wanted[st.Ino] {
				continue
			}
			raw, err := os.ReadFile(base + "comm")
			if err != nil {
				continue
			}
			name := strings.TrimSpace(string(raw))
			if old, ok := found[st.Ino]; !valid(name) || ok && old != name {
				name = ""
			}
			found[st.Ino] = name
		}
	}
	return found
}
