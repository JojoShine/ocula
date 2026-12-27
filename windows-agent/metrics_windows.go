package main

import (
	"fmt"
	"net"
	"path/filepath"
	"runtime"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

var (
	kernel32     = windows.NewLazySystemDLL("kernel32.dll")
	systemTimes  = kernel32.NewProc("GetSystemTimes")
	memoryStatus = kernel32.NewProc("GlobalMemoryStatusEx")
)

func osInfo() (string, string) {
	name := "Microsoft Windows"
	v := windows.RtlGetVersion()
	version := fmt.Sprintf("%d.%d.%d", v.MajorVersion, v.MinorVersion, v.BuildNumber)
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows NT\CurrentVersion`, registry.QUERY_VALUE)
	if err == nil {
		defer key.Close()
		if product, _, err := key.GetStringValue("ProductName"); err == nil {
			name = product
		}
		if revision, _, err := key.GetIntegerValue("UBR"); err == nil {
			version += fmt.Sprintf(".%d", revision)
		}
	}
	return name, version
}

func (s *snapshot) disks() {
	dir, err := windows.GetSystemDirectory()
	if err != nil {
		return
	}
	s.Disk = strings.ToUpper(filepath.VolumeName(dir))
	bits, err := windows.GetLogicalDrives()
	if err != nil {
		return
	}
	for i := 0; i < 26; i++ {
		if bits&(1<<i) == 0 {
			continue
		}
		letter := string(rune('A'+i)) + ":"
		path, _ := windows.UTF16PtrFromString(letter + `\`)
		if windows.GetDriveType(path) != windows.DRIVE_FIXED {
			continue
		}
		var avail, total, free uint64
		if windows.GetDiskFreeSpaceEx(path, &avail, &total, &free) != nil || total == 0 || free > total {
			continue
		}
		if letter == s.Disk {
			s.Values["rootTotal"] = float64(total)
			s.Values["rootUsed"] = float64(total - free)
			s.Values["rootAvailable"] = float64(free)
		} else {
			s.Mounts = append(s.Mounts, drive{letter, total, total - free, free})
		}
	}
}

// Report only the interface used by the authenticated connection to Ocula.
func (s *snapshot) network(ip net.IP, c *counters) {
	if ip == nil || ip.IsLoopback() {
		return
	}
	interfaces, _ := net.Interfaces()
	for _, nic := range interfaces {
		addresses, _ := nic.Addrs()
		for _, a := range addresses {
			addr, ok := a.(*net.IPNet)
			if !ok || !addr.IP.Equal(ip) {
				continue
			}
			s.IP = ip.String()
			s.Interface = nic.Name
			if len(nic.Name) > 63 {
				s.Interface = fmt.Sprint(nic.Index)
			}
			row := windows.MibIfRow2{InterfaceIndex: uint32(nic.Index)}
			if windows.GetIfEntry2Ex(0, &row) == nil {
				c.nic = nic.Index
				c.rx = row.InOctets
				c.tx = row.OutOctets
			}
			return
		}
	}
}

func sample(old counters, ip net.IP) (*snapshot, counters) {
	s := &snapshot{OSID: "windows", Values: map[string]float64{"cores": float64(runtime.NumCPU())}}
	s.Name, s.Version = osInfo()
	c := counters{at: time.Now()}
	systemTimes.Call(uintptr(unsafe.Pointer(&c.idle)), uintptr(unsafe.Pointer(&c.kernel)), uintptr(unsafe.Pointer(&c.user)))
	var mem struct {
		length, load     uint32
		total, available uint64
		other            [5]uint64
	}
	mem.length = uint32(unsafe.Sizeof(mem))
	if ok, _, _ := memoryStatus.Call(uintptr(unsafe.Pointer(&mem))); ok != 0 {
		s.Values["memTotal"] = float64(mem.total)
		s.Values["memAvailable"] = float64(mem.available)
	}
	procs, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err == nil {
		defer windows.CloseHandle(procs)
		var p windows.ProcessEntry32
		p.Size = uint32(unsafe.Sizeof(p))
		for err = windows.Process32First(procs, &p); err == nil; err = windows.Process32Next(procs, &p) {
			s.Values["processes"]++
		}
	}
	s.disks()
	s.network(ip, &c)
	rates(s.Values, old, c)
	return s, c
}
