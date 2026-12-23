package hostmetrics

import (
	"bufio"
	"io"
	"os"
	"strings"
	"syscall"
)

func filesystemUsage(snapshot *Snapshot) {
	values := snapshot.Values
	var st syscall.Statfs_t
	if syscall.Statfs("/", &st) == nil && st.Blocks > 0 && st.Bfree <= st.Blocks {
		values["rootTotal"] = float64(st.Blocks) * float64(st.Bsize)
		values["rootUsed"] = float64(st.Blocks-st.Bfree) * float64(st.Bsize)
		values["rootAvailable"] = float64(st.Bavail) * float64(st.Bsize)
	}
	f, err := os.Open("/proc/self/mountinfo")
	if err != nil {
		return
	}
	defer f.Close()
	snapshot.Mounts = localMounts(f, syscall.Statfs)
}

func localMounts(r io.Reader, statfs func(string, *syscall.Statfs_t) error) []Mount {
	var mounts []Mount
	seen := make(map[string]bool)
	unescape := strings.NewReplacer(`\040`, " ", `\134`, `\`)
	scanner := bufio.NewScanner(r)
	for len(mounts) < 32 && scanner.Scan() {
		before, after, ok := strings.Cut(scanner.Text(), " - ")
		fields, source := strings.Fields(before), strings.Fields(after)
		// Only query local block filesystems. Avoid network, pseudo and bind mounts.
		if !ok || len(fields) < 6 || len(source) < 2 || fields[3] != "/" ||
			!strings.HasPrefix(source[1], "/dev/") || strings.HasPrefix(source[1], "/dev/loop") {
			continue
		}
		switch source[0] {
		case "ext2", "ext3", "ext4", "xfs", "btrfs", "vfat", "exfat", "f2fs", "ntfs3":
		default:
			continue
		}
		path := unescape.Replace(fields[4])
		if len(path) < 2 || len(path) > 256 || path[0] != '/' || seen[fields[2]] || seen[path] {
			continue
		}
		var st syscall.Statfs_t
		if statfs(path, &st) != nil || st.Blocks == 0 || st.Bsize <= 0 {
			continue
		}
		seen[fields[2]], seen[path] = true, true
		mounts = append(mounts, Mount{Path: path, Total: st.Blocks * uint64(st.Bsize)})
	}
	if scanner.Err() != nil {
		return nil
	}
	return mounts
}
