package main

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

func setupConfig(server, token, iis string, events bool, dir string) (config, error) {
	c := config{
		Server: strings.TrimRight(strings.TrimSpace(server), "/"),
		Token:  strings.TrimSpace(token),
		Events: events,
		IIS:    map[string]string{},
	}
	u, err := url.Parse(c.Server)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || strings.EqualFold(u.Hostname(), "console.example.com") || strings.HasSuffix(u.Path, "/api/v1") {
		return config{}, errors.New("请填写实际控制台的 HTTPS 地址，保留部署子路径，不含 /api/v1。")
	}
	if iis = strings.TrimSpace(iis); iis != "" {
		c.IIS["site1"] = iis
	}
	if _, err := newAgent(c, dir); err != nil {
		return config{}, errors.New("请检查 HTTPS 地址和本机专属 Token。IIS 目录请填写本机绝对路径或留空。")
	}
	return c, nil
}

func unpackProgram(dir string, data []byte, names ...string) error {
	pkg, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return err
	}
	// Only install the collector and its notices from the embedded distribution.
	for _, name := range names {
		body, err := fs.ReadFile(pkg, name)
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(dir, name), body, 0600); err != nil {
			return err
		}
	}
	return nil
}

func writeSetupFiles(dir string, data []byte, c config, ca []byte) error {
	if err := unpackProgram(dir, data, "ocula-windows.exe", "LICENSE-Go.txt", "LICENSE-x-sys.txt", "README.md"); err != nil {
		return err
	}
	if len(ca) > 0 {
		if err := os.WriteFile(filepath.Join(dir, "ca.pem"), ca, 0600); err != nil {
			return err
		}
	}
	body, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "config.json"), body, 0600)
}

func replaceProgram(exe, next string, stop, verify, restart func() error) error {
	backup := exe + ".previous"
	if _, err := os.Lstat(backup); !os.IsNotExist(err) {
		if err != nil {
			return err
		}
		return errors.New("上次更新的备份仍存在，请先检查 " + backup)
	}
	if err := stop(); err != nil {
		return err
	}
	if err := os.Rename(exe, backup); err != nil {
		return errors.Join(err, restart())
	}
	err := os.Rename(next, exe)
	if err == nil {
		err = verify()
	}
	if err == nil {
		return os.Remove(backup)
	}
	if stopErr := stop(); stopErr != nil {
		return errors.Join(err, stopErr)
	}
	if restoreErr := os.Rename(backup, exe); restoreErr != nil {
		return errors.Join(err, fmt.Errorf("恢复失败，原程序保留在 %s：%w", backup, restoreErr))
	}
	return errors.Join(fmt.Errorf("%w\n已恢复原程序，配置未变。", err), restart())
}
