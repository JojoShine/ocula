//go:build setup

package main

import (
	_ "embed"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
)

//go:embed dist/ocula-windows-amd64.zip
var distribution []byte

func grantService(dir, sid, rights string) error {
	sd, err := windows.SecurityDescriptorFromString("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;" + rights + ";;;" + sid + ")")
	if err != nil {
		return err
	}
	acl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, acl, nil)
}

func install(server, token, iis, caPath string, events bool) (result error) {
	base, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
	if err != nil {
		return err
	}
	root := filepath.Join(base, serviceName)
	if err := os.Mkdir(root, 0700); err != nil {
		if os.IsExist(err) {
			return fmt.Errorf("安装目录已存在，未覆盖任何文件。请先检查 %s", root)
		}
		return err
	}
	defer func() {
		if result != nil {
			result = errors.Join(result, os.RemoveAll(root))
		}
	}()

	var ca []byte
	if caPath = strings.TrimSpace(caPath); caPath != "" {
		if !filepath.IsAbs(caPath) || strings.HasPrefix(filepath.Clean(caPath), `\\`) {
			return errors.New("请输入本机 CA 证书文件的绝对路径。")
		}
		info, err := os.Stat(caPath)
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() || info.Size() == 0 || info.Size() > 1<<20 {
			return errors.New("请选择不超过 1 MB 的 PEM 证书文件。")
		}
		ca, err = os.ReadFile(caPath)
		if err != nil {
			return err
		}
	}
	cfg, err := setupConfig(server, token, iis, events, root)
	if err != nil {
		return err
	}
	service, err := registerService(filepath.Join(root, "ocula-windows.exe"))
	if err != nil {
		return fmt.Errorf("注册 OculaWindows 服务失败：%w", err)
	}
	defer service.Close()
	defer func() {
		if result == nil {
			return
		}
		_, stopErr := service.Control(svc.Stop)
		if errors.Is(stopErr, windows.ERROR_SERVICE_NOT_ACTIVE) {
			stopErr = nil
		}
		result = errors.Join(result, stopErr, service.Delete())
	}()
	sid, _, _, err := windows.LookupSID("", serviceAccount)
	if err != nil {
		return err
	}
	// Restrict all inherited access before writing the token. Only checkpoints are writable.
	if err := grantService(root, sid.String(), "FRFX"); err != nil {
		return err
	}
	state := filepath.Join(root, "state")
	if err := os.Mkdir(state, 0700); err != nil {
		return err
	}
	const modify = "0x1301bf" // Read, write, execute and delete, without changing permissions.
	if err := grantService(state, sid.String(), modify); err != nil {
		return err
	}
	if err := writeSetupFiles(root, distribution, cfg, ca); err != nil {
		return err
	}
	if len(ca) > 0 {
		if _, err := newAgent(cfg, root); err != nil {
			return fmt.Errorf("请检查私有 CA 证书：%w", err)
		}
	}
	if err := service.Start(); err != nil {
		return fmt.Errorf("服务启动失败：%w", err)
	}
	for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline); {
		status, err := service.Query()
		if err != nil {
			return err
		}
		switch status.State {
		case svc.Running:
			return nil
		case svc.Stopped:
			return fmt.Errorf("服务已停止，Windows 错误码 %d。", status.Win32ExitCode)
		}
		time.Sleep(200 * time.Millisecond)
	}
	return errors.New("等待 OculaWindows 服务启动超时。")
}
