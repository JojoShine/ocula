package main

import (
	"crypto/sha256"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

var tcpTable = windows.NewLazySystemDLL("iphlpapi.dll").NewProc("GetExtendedTcpTable")
var procMem = kernel32.NewProc("K32GetProcessMemoryInfo")
var safeProcess = regexp.MustCompile(`^[a-zA-Z0-9_.+-]{1,32}$`)

func localTCP(visit func(uint32, netip.AddrPort, netip.AddrPort, uint32)) bool {
	var size uint32
	for i := 0; i < 3; i++ {
		if size > 16<<20 {
			return false
		}
		buf := make([]byte, size)
		var head *byte
		if size > 0 {
			head = &buf[0]
		}
		rc, _, _ := tcpTable.Call(uintptr(unsafe.Pointer(head)), uintptr(unsafe.Pointer(&size)), 0, windows.AF_INET, 5, 0)
		if rc == 0 {
			return tcpRows(buf, visit)
		}
		if rc != uintptr(windows.ERROR_INSUFFICIENT_BUFFER) {
			return false
		}
	}
	return false
}
func processes(until time.Time, visit func(uint32, string)) bool {
	h, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return false
	}
	defer windows.CloseHandle(h)
	var p windows.ProcessEntry32
	p.Size = uint32(unsafe.Sizeof(p))
	for err = windows.Process32First(h, &p); err == nil; err = windows.Process32Next(h, &p) {
		if time.Now().After(until) {
			return false
		}
		name := windows.UTF16ToString(p.ExeFile[:])
		if len(name) > 96 {
			continue
		}
		visit(p.ProcessID, name)
	}
	return err == windows.ERROR_NO_MORE_FILES
}
func tcpOwners(until time.Time) map[[2]netip.AddrPort]string {
	names := map[uint32]string{}
	processes(until, func(pid uint32, name string) {
		if safeProcess.MatchString(name) {
			names[pid] = name
		}
	})
	owners := map[[2]netip.AddrPort]string{}
	if time.Now().Before(until) {
		localTCP(func(state uint32, l, r netip.AddrPort, pid uint32) {
			if name := names[pid]; state == 5 && name != "" {
				owners[[2]netip.AddrPort{l, r}] = name
			}
		})
	}
	return owners
}
func inspectProcess(pid uint32, name string, old counters, c *counters) (process, string) {
	p := process{PID: pid, Name: name}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return p, ""
	}
	defer windows.CloseHandle(h)
	var creation, exit, k, u windows.Filetime
	if windows.GetProcessTimes(h, &creation, &exit, &k, &u) == nil {
		ticks := func(t windows.Filetime) int64 { return int64(t.HighDateTime)<<32 | int64(t.LowDateTime) }
		now := procTime{ticks(creation), ticks(k) + ticks(u)}
		c.times[pid] = now
		if before, ok := old.times[pid]; ok && before.created == now.created && now.used >= before.used && c.at.After(old.at) {
			pct := min(100, float64(now.used-before.used)/1e5/c.at.Sub(old.at).Seconds()/float64(runtime.NumCPU()))
			p.CPU = &pct
		}
	}
	var mem struct {
		Size, Faults     uint32
		Peak, WorkingSet uintptr
		Rest             [6]uintptr
	}
	mem.Size = uint32(unsafe.Sizeof(mem))
	if ok, _, _ := procMem.Call(uintptr(h), uintptr(unsafe.Pointer(&mem)), uintptr(mem.Size)); ok != 0 {
		p.RSS = uint64(mem.WorkingSet)
	}
	var path [1024]uint16
	n := uint32(len(path))
	if windows.QueryFullProcessImageName(h, 0, &path[0], &n) != nil {
		return p, ""
	}
	return p, windows.UTF16ToString(path[:n])
}
func runtimeInventory(old counters, c *counters, s *snapshot) []string {
	inv := &inventory{}
	s.Inventory = inv
	c.times = map[uint32]procTime{}
	names := map[uint32]string{}
	var paths []string
	inv.Partial = !processes(time.Now().Add(500*time.Millisecond), func(pid uint32, name string) {
		names[pid] = name
		p, path := inspectProcess(pid, name, old, c)
		if path != "" {
			paths = append(paths, path)
		}
		inv.Top = append(inv.Top, p)
	})
	slices.SortFunc(inv.Top, func(a, b process) int {
		if a.RSS > b.RSS {
			return -1
		}
		if a.RSS < b.RSS {
			return 1
		}
		return 0
	})
	inv.Top = inv.Top[:min(12, len(inv.Top))]
	var connected []socket
	inv.TCPReadable = localTCP(func(state uint32, l, r netip.AddrPort, pid uint32) {
		row := socket{Local: l.String(), PID: pid, Name: names[pid]}
		switch state {
		case 2:
			inv.Listening++
			if len(inv.Sockets) < 64 {
				inv.Sockets = append(inv.Sockets, row)
			}
		case 5:
			inv.Established++
			row.Remote = r.String()
			if len(connected) < 64 {
				connected = append(connected, row)
			}
		}
	})
	if inv.TCPReadable {
		s.Values["tcp"] = float64(inv.Established)
	}
	inv.Sockets = append(inv.Sockets, connected...)
	return paths
}
func textValue(k registry.Key, name string) string {
	s, _, err := k.GetStringValue(name)
	if err != nil || len(s) > 128 {
		return ""
	}
	return strings.TrimSpace(s)
}

var updating atomic.Bool

func softwareAudit() *audit {
	a := &audit{At: time.Now().UTC(), Architecture: runtime.GOARCH, Components: []object{}, Updates: []object{}, Source: "unavailable"}
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, `HARDWARE\DESCRIPTION\System\BIOS`, registry.QUERY_VALUE); err == nil {
		a.Vendor = textValue(k, "BIOSVendor")
		a.BIOS = textValue(k, "BIOSVersion")
		a.Model = textValue(k, "SystemProductName")
		a.Date = textValue(k, "BIOSReleaseDate")
		k.Close()
	}
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, `HARDWARE\DESCRIPTION\System\CentralProcessor\0`, registry.QUERY_VALUE); err == nil {
		if raw, _, err := k.GetBinaryValue("Update Revision"); err == nil && len(raw) > 0 && len(raw) <= 16 {
			a.Microcode = fmt.Sprintf("%x", raw)
		}
		k.Close()
	}
	for path, name := range map[string]string{`SOFTWARE\Microsoft\InetStp`: "iis", `SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full`: "dotnet-framework"} {
		if k, err := registry.OpenKey(registry.LOCAL_MACHINE, path, registry.QUERY_VALUE); err == nil {
			if name == "iis" {
				a.add(name, strings.TrimPrefix(textValue(k, "VersionString"), "Version "))
			} else {
				a.add(name, textValue(k, "Version"))
			}
			k.Close()
		}
	}
	for _, view := range []uint32{registry.WOW64_64KEY, registry.WOW64_32KEY} {
		root, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`, registry.READ|view)
		if err != nil {
			continue
		}
		entries, err := root.ReadSubKeyNames(4096)
		if err != nil && err != io.EOF {
			root.Close()
			continue
		}
		for _, entry := range entries {
			k, err := registry.OpenKey(root, entry, registry.QUERY_VALUE|view)
			if err != nil {
				continue
			}
			display := textValue(k, "DisplayName")
			for _, r := range productNames {
				if r.pattern.MatchString(display) {
					a.add(r.name, textValue(k, "DisplayVersion"))
					break
				}
			}
			k.Close()
		}
		root.Close()
	}
	// A stuck Windows Update provider must not prevent the firmware audit.
	if !updating.CompareAndSwap(false, true) {
		return a
	}
	progress := make(chan audit, 2)
	go func(copy audit) {
		defer updating.Store(false)
		defer close(progress)
		cachedUpdates(&copy, progress)
		progress <- copy
	}(*a)
	timer := time.NewTimer(30 * time.Second)
	defer timer.Stop()
	for {
		select {
		case result, ok := <-progress:
			if !ok {
				return a
			}
			a = &result
		case <-timer.C:
			return a
		}
	}
}

func scanImages(paths []string) object {
	var skipped, failed int
	seen := map[string]bool{}
	files := []object{}
	budget := int64(96 << 20)
	for _, path := range paths {
		key := strings.ToLower(path)
		if seen[key] {
			continue
		}
		seen[key] = true
		if len(files) >= 160 || !strings.HasSuffix(key, ".exe") || strings.HasPrefix(path, `\\`) || len(filepath.Base(path)) > 96 {
			skipped++
			continue
		}
		f, err := os.Open(path)
		if err != nil {
			failed++
			continue
		}
		info, err := f.Stat()
		if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > min(budget, 16<<20) {
			f.Close()
			skipped++
			continue
		}
		h := sha256.New()
		n, err := io.Copy(h, io.LimitReader(f, info.Size()+1))
		f.Close()
		budget -= n
		if err != nil || n != info.Size() {
			failed++
			continue
		}
		files = append(files, object{"name": filepath.Base(path), "sha256": fmt.Sprintf("%x", h.Sum(nil))})
	}
	return object{"at": time.Now().UnixMilli(), "scanned": len(files), "skipped": skipped, "errors": failed, "yara": false, "files": files}
}

func (a *agent) enrichWindows(s *snapshot, c *counters, stats object) {
	if !a.policy.Inventory {
		return
	}
	paths := runtimeInventory(a.prev, c, s)
	s.Inventory.RDP = registryFlag(`SYSTEM\CurrentControlSet\Control\Terminal Server`, "fDenyTSConnections", 0)
	s.Inventory.SMB1 = registryFlag(`SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters`, "SMB1", 1)
	if a.policy.Security {
		c.startup = startupFingerprint()
		if c.startup != "" && a.prev.startup != "" {
			changed := c.startup != a.prev.startup
			s.Inventory.StartupChanged = &changed
		}
	}
	if report := a.audit.get(softwareAudit); report != nil {
		stats["softwareAudit"] = report
	}
	if !a.policy.Security || !a.cfg.Intel {
		return
	}
	if a.hashes != nil {
		select {
		case s.Intel = <-a.hashes:
			a.hashes = nil
		default:
		}
	}
	if a.hashes == nil && time.Since(a.lastHash) > 5*time.Minute {
		a.lastHash = time.Now()
		ch := make(chan object, 1)
		a.hashes = ch
		go func() { ch <- scanImages(paths) }()
	}
}
