package hostmetrics

import (
	"bufio"
	"context"
	"io"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"
)

// Keep the same bounded, read-only columns as SSH. Partial output could
// incorrectly turn a partitioned disk into an apparently unused disk.
func blockLayout() string {
	const limit = 16 * 1024
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	path := "/usr/bin/lsblk"
	if _, err := os.Stat(path); os.IsNotExist(err) {
		path = "/bin/lsblk"
	}
	cmd := exec.CommandContext(ctx, path, "-bnP", "-e", "1,7,11", "-o", "NAME,KNAME,PKNAME,TYPE,SIZE,FSTYPE,MOUNTPOINT")
	cmd.Env = []string{"LC_ALL=C"}
	out, err := cmd.StdoutPipe()
	if err != nil || cmd.Start() != nil {
		return ""
	}
	data, err := io.ReadAll(io.LimitReader(out, limit+1))
	if err != nil || len(data) > limit {
		cancel()
	}
	if cmd.Wait() != nil || ctx.Err() != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

func filesystemUsage(snapshot *Snapshot) {
	snapshot.BlockLayout = blockLayout()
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
		if statfs(path, &st) != nil || st.Blocks == 0 || st.Bsize <= 0 || st.Bfree > st.Blocks || st.Bavail > st.Bfree {
			continue
		}
		seen[fields[2]], seen[path] = true, true
		size := uint64(st.Bsize)
		mounts = append(mounts, Mount{
			Path:      path,
			Total:     st.Blocks * size,
			Used:      (st.Blocks - st.Bfree) * size,
			Available: st.Bavail * size,
		})
	}
	if scanner.Err() != nil {
		return nil
	}
	return mounts
}
