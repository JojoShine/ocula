package main

import (
	"crypto/sha256"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/go-ole/go-ole"
	"github.com/go-ole/go-ole/oleutil"
	"golang.org/x/sys/windows/registry"
)

// Compare the local Run/RunOnce baseline without exporting names or values.
func startupFingerprint() string {
	sum := sha256.New()
	for _, view := range []uint32{registry.WOW64_64KEY, registry.WOW64_32KEY} {
		for _, key := range []string{"Run", "RunOnce"} {
			k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows\CurrentVersion\`+key, registry.QUERY_VALUE|view)
			if err == registry.ErrNotExist {
				continue
			}
			if err != nil {
				return ""
			}
			names, err := k.ReadValueNames(257)
			if (err != nil && err != io.EOF) || len(names) > 256 {
				k.Close()
				return ""
			}
			sort.Strings(names)
			for _, name := range names {
				value, _, err := k.GetStringValue(name)
				if err != nil {
					k.Close()
					return ""
				}
				fmt.Fprintf(sum, "%d:%s:%q:%q\n", view, key, name, value)
			}
			k.Close()
		}
	}
	return fmt.Sprintf("%x", sum.Sum(nil))
}
func registryFlag(path, name string, on uint64) *bool {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, path, registry.QUERY_VALUE)
	if err != nil {
		return nil
	}
	defer k.Close()
	v, _, err := k.GetIntegerValue(name)
	if err != nil || v > 1 {
		return nil
	}
	value := v == on
	return &value
}

// Only fixed local namespaces and columns are used. No remote WMI or commands.
func queryLocal(locator *ole.IDispatch, ns, query string, visit func(*ole.IDispatch)) error {
	service, err := oleutil.CallMethod(locator, "ConnectServer", ".", ns)
	if err != nil {
		return err
	}
	defer service.Clear()
	rows, err := oleutil.CallMethod(service.ToIDispatch(), "ExecQuery", query)
	if err != nil {
		return err
	}
	defer rows.Clear()
	return oleutil.ForEach(rows.ToIDispatch(), func(row *ole.VARIANT) error {
		defer row.Clear()
		if d := row.ToIDispatch(); d != nil {
			visit(d)
		}
		return nil
	})
}
func machineStatus(a *audit) {
	obj, err := oleutil.CreateObject("WbemScripting.SWbemLocator")
	if err != nil {
		return
	}
	defer obj.Release()
	loc, err := obj.QueryInterface(ole.IID_IDispatch)
	if err != nil {
		return
	}
	defer loc.Release()
	if err := queryLocal(loc, `root\cimv2`, "SELECT HotFixID FROM Win32_QuickFixEngineering", func(item *ole.IDispatch) {
		kb := strings.ToUpper(property(item, "HotFixID"))
		if strings.HasPrefix(kb, "KB") && kbID.MatchString(kb[2:]) {
			a.Installed = append(a.Installed, kb)
		}
	}); err != nil {
		a.Installed = nil
	}
	sort.Sort(sort.Reverse(sort.StringSlice(a.Installed)))
	if len(a.Installed) > 128 {
		a.Installed = a.Installed[:128]
	}
	if err := queryLocal(loc, `root\Microsoft\Windows\Defender`, "SELECT RealTimeProtectionEnabled FROM MSFT_MpComputerStatus", func(item *ole.IDispatch) {
		v := property(item, "RealTimeProtectionEnabled")
		if v == "true" || v == "false" {
			enabled := v == "true"
			a.Defender = &enabled
		}
	}); err != nil {
		a.Defender = nil
	}
}
