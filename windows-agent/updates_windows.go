package main

import (
	"fmt"
	"regexp"
	"runtime"
	"strings"

	"github.com/go-ole/go-ole"
	"github.com/go-ole/go-ole/oleutil"
)

func property(d *ole.IDispatch, name string, args ...any) string {
	v, err := oleutil.GetProperty(d, name, args...)
	if err != nil {
		return ""
	}
	defer v.Clear()
	return fmt.Sprint(v.Value())
}
func listProperty(d *ole.IDispatch, name string, limit int) []string {
	v, err := oleutil.GetProperty(d, name)
	if err != nil {
		return nil
	}
	defer v.Clear()
	items := v.ToIDispatch()
	if items == nil {
		return nil
	}
	var out []string
	for i := 0; i < limit; i++ {
		entry := property(items, "Item", i)
		if entry == "" {
			break
		}
		out = append(out, entry)
	}
	return out
}

var kbID = regexp.MustCompile(`^[0-9]{5,9}$`)
var cveID = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,10}$`)

func cachedUpdates(a *audit, progress chan<- audit) {
	// Stay on the COM apartment's thread. Never contact a public server or install updates.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := ole.CoInitializeEx(0, ole.COINIT_MULTITHREADED); err != nil {
		return
	}
	defer ole.CoUninitialize()
	machineStatus(a)
	progress <- *a
	obj, err := oleutil.CreateObject("Microsoft.Update.Session")
	if err != nil {
		return
	}
	defer obj.Release()
	session, err := obj.QueryInterface(ole.IID_IDispatch)
	if err != nil {
		return
	}
	defer session.Release()
	searcher, err := oleutil.CallMethod(session, "CreateUpdateSearcher")
	if err != nil {
		return
	}
	defer searcher.Clear()
	s := searcher.ToIDispatch()
	if s == nil {
		return
	}
	if _, err = oleutil.PutProperty(s, "Online", false); err != nil {
		return
	}
	results, err := oleutil.CallMethod(s, "Search", "IsInstalled=0 and Type='Software' and IsHidden=0")
	if err != nil {
		return
	}
	defer results.Clear()
	result := results.ToIDispatch()
	if result == nil || property(result, "ResultCode") != "2" {
		return
	}
	data, err := oleutil.GetProperty(result, "Updates")
	if err != nil {
		return
	}
	defer data.Clear()
	list := data.ToIDispatch()
	if list == nil {
		return
	}
	var count int
	if _, err = fmt.Sscan(property(list, "Count"), &count); err != nil || count < 0 {
		return
	}
	a.Source = "windows-update-cache"
	for i := 0; i < count; i++ {
		if i >= 256 || len(a.Updates) >= 80 {
			a.Source = "windows-update-partial"
			break
		}
		v, err := oleutil.GetProperty(list, "Item", i)
		if err != nil {
			a.Source = "windows-update-partial"
			continue
		}
		if item := v.ToIDispatch(); item != nil {
			severity := map[string]string{"critical": "critical", "important": "high", "moderate": "medium", "low": "low"}[strings.ToLower(property(item, "MsrcSeverity"))]
			if severity != "" {
				cves := listProperty(item, "CveIDs", 32)
				for _, kb := range listProperty(item, "KBArticleIDs", 4) {
					if !kbID.MatchString(kb) {
						continue
					}
					added := false
					for _, id := range cves {
						if len(a.Updates) < 80 && cveID.MatchString(id) {
							a.Updates = append(a.Updates, object{"advisoryId": "KB" + kb, "severity": severity, "pkg": "Windows Update", "cveId": id})
							added = true
						}
					}
					if !added && len(a.Updates) < 80 {
						a.Updates = append(a.Updates, object{"advisoryId": "KB" + kb, "severity": severity, "pkg": "Windows Update"})
					}
				}
			}
		}
		v.Clear()
	}
}
