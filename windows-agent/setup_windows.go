//go:build setup

package main

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"ocula/agent/enroll"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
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

func localFile(path string, limit int64) ([]byte, error) {
	if !filepath.IsAbs(path) || strings.HasPrefix(filepath.Clean(path), `\\`) {
		return nil, errors.New("请输入本机文件的绝对路径。")
	}
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() == 0 || info.Size() > limit {
		return nil, errors.New("文件为空、过大或格式不正确。")
	}
	return os.ReadFile(path)
}

func install(server, token, iis, caPath string, events, autoIIS, intel bool) (result error) {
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

	token = strings.TrimSpace(token)
	caPath = strings.TrimSpace(caPath)
	if strings.HasSuffix(strings.ToLower(token), ".ocula") && filepath.IsAbs(token) {
		raw, err := localFile(token, enroll.MaxCode)
		if err != nil {
			return err
		}
		token = strings.TrimSpace(string(raw))
		if !strings.HasPrefix(token, enroll.Prefix) {
			return errors.New("请选择一次性安装码文件。")
		}
	}
	join := strings.HasPrefix(token, enroll.Prefix)
	if join {
		code, err := enroll.Parse(token)
		if err != nil {
			return err
		}
		if caPath != "" || (strings.TrimSpace(server) != "" && strings.TrimRight(strings.TrimSpace(server), "/") != code.Server) {
			return errors.New("使用安装码时请留空地址与证书字段。")
		}
		server = code.Server
	} else if strings.HasPrefix(token, enroll.ProfilePrefix) {
		return errors.New("信任配置不能用作安装码。")
	}
	cfg, err := setupConfig(server, token, iis, events, root)
	if err != nil {
		return err
	}
	cfg.AutoIIS = autoIIS
	cfg.Intel = intel
	var ca []byte
	if caPath != "" {
		ca, err = localFile(caPath, 1<<20)
		if err != nil {
			return err
		}
		if strings.HasSuffix(strings.ToLower(caPath), ".ocula") {
			cfg.Trust, err = enroll.Profile(string(ca), cfg.Server)
			if err != nil {
				return err
			}
			ca = nil
		}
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
		result = errors.Join(result, stopService(service), service.Delete())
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
	if join {
		code, credential, err := enroll.Exchange(context.Background(), token)
		if err != nil {
			return err
		}
		cfg.Token, cfg.Trust = credential, code.Trust
	}
	if err := writeSetupFiles(root, distribution, cfg, ca); err != nil {
		return err
	}
	if len(ca) > 0 {
		if _, err := newAgent(cfg, root); err != nil {
			return fmt.Errorf("请检查私有 CA 证书：%w", err)
		}
	}
	return startVerified(service)
}

func startVerified(service *mgr.Service) error {
	if err := service.Start(verifyArgument); err != nil {
		return fmt.Errorf("服务启动失败：%w", err)
	}
	for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); {
		status, err := service.Query()
		if err != nil {
			return err
		}
		switch status.State {
		case svc.Running:
			return nil
		case svc.Stopped:
			if msg := verificationMessages[status.ServiceSpecificExitCode]; msg != "" {
				return errors.New(msg)
			}
			return fmt.Errorf("服务已停止，Windows 错误码 %d。", status.Win32ExitCode)
		}
		time.Sleep(200 * time.Millisecond)
	}
	return errors.New("等待服务启动和首次心跳确认超时。")
}

func stopService(service *mgr.Service) error {
	for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline); {
		status, err := service.Query()
		if err != nil {
			return err
		}
		switch status.State {
		case svc.Stopped:
			return nil
		case svc.Running:
			if _, err := service.Control(svc.Stop); err != nil && !errors.Is(err, windows.ERROR_SERVICE_NOT_ACTIVE) {
				return err
			}
		}
		time.Sleep(200 * time.Millisecond)
	}
	return errors.New("等待原服务停止超时。")
}

// Only replace the registered collector. Preserve its token, CA, ACLs and IIS checkpoints.
func updateInstalled(root, profilePath, pin string) (result error) {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	service, err := m.OpenService(serviceName)
	if err != nil {
		return err
	}
	defer service.Close()
	sc, err := service.Config()
	if err != nil {
		return err
	}
	exe := filepath.Join(root, "ocula-windows.exe")
	if !strings.EqualFold(strings.Trim(sc.BinaryPathName, `"`), exe) || !strings.EqualFold(sc.ServiceStartName, serviceAccount) {
		return errors.New("现有服务的路径或账号与标准安装不符，未作更改。")
	}
	for _, path := range []string{root, exe, filepath.Join(root, "config.json")} {
		name, err := windows.UTF16PtrFromString(path)
		if err != nil {
			return err
		}
		attrs, err := windows.GetFileAttributes(name)
		if err != nil {
			return err
		}
		if attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
			return errors.New("无法更新重解析点中的安装文件。")
		}
	}
	cfg, err := readConfig(filepath.Join(root, "config.json"))
	if err != nil {
		return err
	}
	client, err := newAgent(cfg, root)
	if err != nil {
		return err
	}
	bundle := distribution
	if pin != "" {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
		defer cancel()
		bundle, err = client.approvedPackage(ctx, pin)
		if err != nil {
			return err
		}
	}
	if path := strings.TrimSpace(profilePath); path != "" {
		if cfg.Trust != nil {
			return errors.New("已配置信任，请留空信任文件。")
		}
		if _, err := os.Lstat(filepath.Join(root, "ca.pem")); !os.IsNotExist(err) {
			return errors.New("请先检查原 ca.pem，未覆盖任何证书。")
		}
		raw, err := localFile(path, enroll.MaxCode)
		if err != nil {
			return err
		}
		if _, err = enroll.Profile(string(raw), strings.TrimRight(cfg.Server, "/")); err != nil {
			return err
		}
		dest := filepath.Join(root, "console.ocula")
		f, err := os.OpenFile(dest, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			return err
		}
		defer func() {
			if result != nil {
				result = errors.Join(result, os.Remove(dest))
			}
		}()
		_, err = f.Write(raw)
		if err = errors.Join(err, f.Close()); err != nil {
			return err
		}
	}
	stage, err := os.MkdirTemp(root, ".update-")
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, os.RemoveAll(stage)) }()
	if err := unpackProgram(stage, bundle, "ocula-windows.exe"); err != nil {
		return err
	}
	status, err := service.Query()
	if err != nil {
		return err
	}
	if status.State != svc.Running && status.State != svc.Stopped {
		return errors.New("现有服务正在切换状态，请稍后重试。")
	}
	return replaceProgram(exe, filepath.Join(stage, "ocula-windows.exe"),
		func() error { return stopService(service) },
		func() error { return startVerified(service) },
		func() error {
			if status.State == svc.Running {
				return service.Start()
			}
			return nil
		})
}
