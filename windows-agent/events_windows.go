package main

import (
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	wevtapi   = windows.NewLazySystemDLL("wevtapi.dll")
	evtQuery  = wevtapi.NewProc("EvtQuery")
	evtNext   = wevtapi.NewProc("EvtNext")
	evtRender = wevtapi.NewProc("EvtRender")
	evtClose  = wevtapi.NewProc("EvtClose")
)

func readHeader(h uintptr) (eventInfo, bool) {
	buf := make([]uint16, 65536)
	var used, props uint32
	ok, _, _ := evtRender.Call(0, h, 1, uintptr(len(buf)*2), uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&used)), uintptr(unsafe.Pointer(&props)))
	if ok == 0 {
		return eventInfo{}, false
	}
	return parseEvent(windows.UTF16ToString(buf))
}

// An unreadable channel must not look like zero failures.
func eventCount(name, filter string) *channel {
	path, _ := windows.UTF16PtrFromString(name)
	query, _ := windows.UTF16PtrFromString(fmt.Sprintf("*[System[(%s) and TimeCreated[timediff(@SystemTime) <= 300000]]]", filter))
	handle, _, _ := evtQuery.Call(0, uintptr(unsafe.Pointer(path)), uintptr(unsafe.Pointer(query)), 0x201) // channel, newest first
	if handle == 0 {
		return nil
	}
	defer evtClose.Call(handle)
	result := &channel{}
	for result.Count < 256 {
		var batch [16]uintptr
		var n uint32
		ok, _, err := evtNext.Call(handle, uintptr(len(batch)), uintptr(unsafe.Pointer(&batch[0])), 500, 0, uintptr(unsafe.Pointer(&n)))
		if ok == 0 {
			if err == windows.ERROR_NO_MORE_ITEMS {
				return result
			}
			return nil
		}
		if n == 0 {
			return nil
		}
		for i, event := range batch[:n] {
			if result.Count+i < 3 {
				if item, ok := readHeader(event); ok {
					result.Recent = append(result.Recent, item)
				}
			}
			evtClose.Call(event)
		}
		result.Count += int(n)
	}
	result.Count = 256
	return result
}

func eventSummary() summary {
	return summary{
		"rdpAuth":           eventCount("Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational", "EventID=1149"),
		"accountChanges":    eventCount("Security", "EventID=4720 or EventID=4722 or EventID=4726"),
		"groupChanges":      eventCount("Security", "EventID=4732 or EventID=4728 or EventID=4756"),
		"tasks":             eventCount("Security", "EventID=4698 or EventID=4702"),
		"services":          eventCount("System", "EventID=7045"),
		"defender":          eventCount("Microsoft-Windows-Windows Defender/Operational", "EventID=1116 or EventID=1118 or EventID=5001"),
		"powershell":        eventCount("Microsoft-Windows-PowerShell/Operational", "Level=1 or Level=2"),
		"auditCleared":      eventCount("Security", "EventID=1102"),
		"failedLogons":      eventCount("Security", "EventID=4625"),
		"systemErrors":      eventCount("System", "Level=1 or Level=2"),
		"applicationErrors": eventCount("Application", "Level=1 or Level=2"),
	}
}
