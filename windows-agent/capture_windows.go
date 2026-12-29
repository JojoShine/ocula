package main

import (
	"context"
	"errors"
	"path/filepath"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Resolve only the locally installed Npcap runtime. Never load a DLL from PATH.
func captureFrames(ctx context.Context, adapter string, observe func([]byte), ready func()) error {
	dir, err := windows.GetSystemDirectory()
	if err != nil {
		return err
	}
	lib, err := windows.LoadLibraryEx(filepath.Join(dir, "Npcap", "wpcap.dll"), 0, windows.LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR|windows.LOAD_LIBRARY_SEARCH_SYSTEM32)
	if err != nil {
		return errors.New("Npcap runtime unavailable")
	}
	defer windows.FreeLibrary(lib)
	procs := map[string]*windows.Proc{}
	dll := windows.DLL{Handle: lib}
	for _, name := range []string{"pcap_open_live", "pcap_setnonblock", "pcap_datalink", "pcap_close", "pcap_next_ex"} {
		p, e := dll.FindProc(name)
		if e != nil {
			return errors.New("incompatible Npcap runtime")
		}
		procs[name] = p
	}
	dev, err := windows.BytePtrFromString(`\Device\NPF_` + adapter)
	if err != nil {
		return err
	}
	var msg [256]byte
	h, _, _ := procs["pcap_open_live"].Call(uintptr(unsafe.Pointer(dev)), 65535, 0, 100, uintptr(unsafe.Pointer(&msg[0])))
	if h == 0 {
		return errors.New("adapter inaccessible to service account")
	}
	defer procs["pcap_close"].Call(h)
	if n, _, _ := procs["pcap_datalink"].Call(h); n != 1 {
		return errors.New("only Ethernet capture is supported")
	}
	if n, _, _ := procs["pcap_setnonblock"].Call(h, 1, uintptr(unsafe.Pointer(&msg[0]))); n != 0 {
		return errors.New("cannot configure Npcap")
	}
	ready()
	for ctx.Err() == nil {
		var header *struct{ Seconds, Micros, Length, Original uint32 }
		var data *byte
		rc, _, _ := procs["pcap_next_ex"].Call(h, uintptr(unsafe.Pointer(&header)), uintptr(unsafe.Pointer(&data)))
		if rc == 0 {
			time.Sleep(10 * time.Millisecond)
			continue
		}
		if rc != 1 || header == nil || data == nil {
			return errors.New("Npcap read failed")
		}
		if header.Length > 0 && header.Length <= 65535 && header.Length == header.Original {
			observe(unsafe.Slice(data, int(header.Length)))
		}
	}
	return nil
}
