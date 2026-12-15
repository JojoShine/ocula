package hostmetrics

import "syscall"

func rootUsage(values map[string]float64) {
	var st syscall.Statfs_t
	if syscall.Statfs("/", &st) == nil && st.Blocks > 0 && st.Bfree <= st.Blocks {
		values["rootTotal"] = float64(st.Blocks) * float64(st.Bsize)
		values["rootUsed"] = float64(st.Blocks-st.Bfree) * float64(st.Bsize)
		values["rootAvailable"] = float64(st.Bavail) * float64(st.Bsize)
	}
}
