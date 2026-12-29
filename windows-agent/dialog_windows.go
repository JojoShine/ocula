//go:build setup

package main

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	title        = "Ocula  ·  Windows 统一探针安装"
	idInstall    = 1
	idCancel     = 2
	idServer     = 101
	idToken      = 102
	idIIS        = 103
	idCA         = 104
	idEvents     = 105
	idAutoIIS    = 106
	idIntel      = 107
	wmInitDialog = 0x110
	wmCommand    = 0x111
	wmClose      = 0x10
	wmFinished   = 0x8001
)

var (
	user32       = windows.NewLazySystemDLL("user32.dll")
	dialogBox    = user32.NewProc("DialogBoxIndirectParamW")
	endDialog    = user32.NewProc("EndDialog")
	getText      = user32.NewProc("GetDlgItemTextW")
	setText      = user32.NewProc("SetDlgItemTextW")
	isChecked    = user32.NewProc("IsDlgButtonChecked")
	postMessage  = user32.NewProc("PostMessageW")
	getItem      = user32.NewProc("GetDlgItem")
	enableWindow = user32.NewProc("EnableWindow")
)

// Standard Win32 DLGTEMPLATE in dialog units. Each item starts on a DWORD boundary.
func dialogTemplate(updating bool) []uint16 {
	const (
		button   = 0x80
		edit     = 0x81
		label    = 0x82
		tabStop  = 0x10000
		input    = tabStop | 0x800000 | 0x80 // WS_BORDER | ES_AUTOHSCROLL
		password = 0x20
	)
	d := []uint16{0x0840, 0x80c8, 0, 0, 0, 0, 0, 324, 226, 0, 0}
	d = append(d, windows.StringToUTF16(title)...)
	d = append(d, 9)
	d = append(d, windows.StringToUTF16("Microsoft YaHei UI")...)
	add := func(class, id, x, y, w, h uint16, style uint32, text string) {
		if len(d)%2 != 0 {
			d = append(d, 0)
		}
		style |= 0x50000000 // WS_CHILD | WS_VISIBLE
		d = append(d, uint16(style), uint16(style>>16), 0, 0, x, y, w, h, id, 0xffff, class)
		d = append(d, windows.StringToUTF16(text)...)
		d = append(d, 0)
		d[4]++
	}
	if updating {
		d[8] = 144
		add(label, 0xffff, 12, 12, 300, 14, 0, "检测到已安装的 OculaWindows 服务")
		add(label, 0xffff, 12, 32, 300, 34, 0, "将更新并重启探针，使用原控制台地址和 Token 验证心跳。\r\n保留已有证书、采集设置和 IIS 日志进度。")
		add(label, 0xffff, 12, 65, 300, 12, 0, "首次补充信任文件（可选，本机 .ocula 文件绝对路径）")
		add(edit, idCA, 12, 80, 300, 16, input, "")
		add(button, idInstall, 138, 112, 106, 20, tabStop|1, "更新并验证心跳")
		add(button, idCancel, 250, 112, 62, 20, tabStop, "取消")
		return d
	}
	add(label, 0xffff, 12, 10, 300, 12, 0, "控制台 HTTPS 地址（使用安装码时留空）")
	add(edit, idServer, 12, 24, 300, 16, input, "")
	add(label, 0xffff, 12, 47, 300, 12, 0, "一次性安装码、安装码文件路径或旧版 Agent Token")
	add(edit, idToken, 12, 61, 300, 16, input|password, "")
	add(label, 0xffff, 12, 84, 300, 12, 0, "IIS 访问日志目录（可选，站点别名 site1）")
	add(edit, idIIS, 12, 98, 300, 16, input, "")
	caLabel := "旧版 Token 可选填本机 PEM 或 .ocula 信任文件路径"
	add(label, 0xffff, 12, 121, 300, 12, 0, caLabel)
	add(edit, idCA, 12, 135, 300, 16, input, "")
	add(button, idEvents, 12, 159, 300, 13, tabStop|3, "采集 Windows 事件摘要（需授予服务账号读取权限）")
	add(button, idAutoIIS, 12, 176, 142, 13, tabStop|3, "发现标准 IIS 站点目录")
	add(button, idIntel, 158, 176, 154, 13, tabStop|3, "允许进程文件哈希比对")
	add(button, idInstall, 168, 197, 76, 19, tabStop|1, "一键安装")
	add(button, idCancel, 250, 197, 62, 19, tabStop, "取消")
	return d
}

func message(hwnd uintptr, text string, icon uint32) {
	windows.MessageBox(windows.HWND(hwnd), windows.StringToUTF16Ptr(text), windows.StringToUTF16Ptr(title), icon)
}

func showSetup() error {
	var instance windows.Handle
	if err := windows.GetModuleHandleEx(windows.GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, nil, &instance); err != nil {
		return err
	}
	base, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
	if err != nil {
		return err
	}
	root := filepath.Join(base, serviceName)
	_, err = os.Stat(filepath.Join(root, "config.json"))
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	updating := err == nil
	done := make(chan error, 1)
	busy := false
	callback := windows.NewCallback(func(hwnd, msg, wp, lp uintptr) uintptr {
		setBusy := func(active bool) {
			busy = active
			caption, enabled := "一键安装", uintptr(1)
			if updating {
				caption = "更新并验证心跳"
			}
			if active {
				caption, enabled = "验证心跳中…", 0
			}
			for _, id := range []uintptr{idServer, idToken, idIIS, idCA, idEvents, idInstall, idCancel} {
				item, _, _ := getItem.Call(hwnd, id)
				if item != 0 {
					enableWindow.Call(item, enabled)
				}
			}
			setText.Call(hwnd, idInstall, uintptr(unsafe.Pointer(windows.StringToUTF16Ptr(caption))))
		}
		switch msg {
		case wmInitDialog:
			return 1 // Let Windows focus the first input.
		case wmClose:
			if !busy {
				endDialog.Call(hwnd, idCancel)
			}
		case wmCommand:
			if busy {
				return 1
			}
			switch uint16(wp) {
			case idCancel:
				endDialog.Call(hwnd, idCancel)
			case idInstall:
				read := func(id uintptr) string {
					var buf [32768]uint16
					getText.Call(hwnd, id, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
					return windows.UTF16ToString(buf[:])
				}
				if updating {
					ca := read(idCA)
					setBusy(true)
					go func() { done <- updateInstalled(root, ca, ""); postMessage.Call(hwnd, wmFinished, 0, 0) }()
					return 1
				}
				server, token, iis, ca := read(idServer), read(idToken), read(idIIS), read(idCA)
				events, _, _ := isChecked.Call(hwnd, idEvents)
				autoIIS, _, _ := isChecked.Call(hwnd, idAutoIIS)
				intel, _, _ := isChecked.Call(hwnd, idIntel)
				setBusy(true)
				go func() {
					done <- install(server, token, iis, ca, events == 1, autoIIS == 1, intel == 1)
					postMessage.Call(hwnd, wmFinished, 0, 0)
				}()
			default:
				return 0
			}
		case wmFinished:
			select {
			case err := <-done:
				if err != nil {
					setBusy(false)
					message(hwnd, "操作未完成\n\n"+err.Error(), windows.MB_ICONERROR)
				} else {
					message(hwnd, "探针已上线，控制台已确认首次心跳。\n\n可到「节点与健康」查看状态。CPU 和网速需等待第二次采样。", windows.MB_ICONINFORMATION)
					endDialog.Call(hwnd, idInstall)
				}
			default:
				return 0
			}
		default:
			return 0
		}
		return 1
	})
	template := dialogTemplate(updating)
	result, _, err := dialogBox.Call(uintptr(instance), uintptr(unsafe.Pointer(&template[0])), 0, callback, 0)
	if result == ^uintptr(0) {
		return err
	}
	return nil
}

func main() {
	runtime.LockOSThread()
	if !windows.GetCurrentProcessToken().IsElevated() {
		exe, err := os.Executable()
		if err == nil && len(os.Args) == 1 {
			err = windows.ShellExecute(0, windows.StringToUTF16Ptr("runas"), windows.StringToUTF16Ptr(exe), windows.StringToUTF16Ptr("--elevated"), nil, windows.SW_SHOWNORMAL)
			if err == nil || errors.Is(err, windows.ERROR_CANCELLED) {
				return
			}
		}
		message(0, "需要管理员权限，请右键选择「以管理员身份运行」。", windows.MB_ICONERROR)
		return
	}
	if len(os.Args) == 3 && os.Args[1] == "--allow-update" {
		base, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
		if err == nil {
			err = updateInstalled(filepath.Join(base, serviceName), "", os.Args[2])
		}
		if err != nil {
			message(0, "更新未完成，"+err.Error(), windows.MB_ICONERROR)
		} else {
			message(0, "更新完成，心跳验证通过。", windows.MB_ICONINFORMATION)
		}
		return
	}
	if err := showSetup(); err != nil {
		message(0, "无法打开安装窗口\n"+strings.TrimSpace(err.Error()), windows.MB_ICONERROR)
	}
}
