package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"ocula/agent/enroll"
	"ocula/agent/internal/reporter"
)

func readEnrollment(path string) (string, error) {
	f := os.Stdin
	if path != "-" {
		var err error
		f, err = os.Open(path)
		if err != nil {
			return "", err
		}
		defer f.Close()
	}
	raw, err := io.ReadAll(io.LimitReader(f, enroll.MaxCode+1))
	if err != nil {
		return "", err
	}
	if len(raw) > enroll.MaxCode {
		return "", errors.New("安装文件过大")
	}
	return strings.TrimSpace(string(raw)), nil
}

func configureTrust(path string, cfg *AgentConfig) error {
	if cfg.TrustFile != "" {
		if cfg.Trust != nil {
			return errors.New("不能重复配置控制台证书")
		}
		raw, err := readEnrollment(cfg.TrustFile)
		if err != nil {
			return err
		}
		cfg.Server = strings.TrimRight(cfg.Server, "/")
		cfg.Trust, err = enroll.Profile(raw, cfg.Server)
		if err != nil {
			return err
		}
	}
	if cfg.Trust == nil {
		return nil
	}
	state := ""
	if path != "" {
		state = path + ".trust"
		if dir := os.Getenv("STATE_DIRECTORY"); filepath.IsAbs(dir) && !strings.Contains(dir, ":") {
			state = filepath.Join(dir, filepath.Base(state))
		}
	}
	var err error
	cfg.client, err = enroll.Client(cfg.Server, cfg.Trust, state, reporter.DefaultHTTPTimeout)
	return err
}

func installAgent(source, path, mode string, cfg AgentConfig) (result error) {
	raw, err := readEnrollment(source)
	if err != nil {
		return err
	}
	code, err := enroll.Parse(raw)
	if err != nil {
		return err
	}
	if mode != "" && mode != code.Mode {
		return errors.New("安装码采集模式不符")
	}
	if _, err = os.Lstat(path + ".trust"); !os.IsNotExist(err) {
		return errors.New("目标信任文件已存在或无法访问")
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	saved := false
	defer func() {
		if !saved {
			result = errors.Join(result, os.Remove(path))
		}
	}()
	code, credential, err := enroll.Exchange(context.Background(), raw)
	if err != nil {
		return errors.Join(err, f.Close())
	}
	cfg.Server, cfg.Token, cfg.Mode, cfg.Trust = code.Server, credential, code.Mode, code.Trust
	if cfg.Mode == "unified" && cfg.LogStateDir == "/var/lib/ocula-agent-logs" {
		cfg.LogStateDir = "/var/lib/ocula-agent-unified"
	}
	enc := json.NewEncoder(f)
	enc.SetIndent("", "  ")
	if err = errors.Join(enc.Encode(cfg), f.Close()); err != nil {
		return err
	}
	saved = true
	client, err := enroll.Client(cfg.Server, cfg.Trust, "", 20*time.Second)
	if err != nil {
		return err
	}
	defer client.CloseIdleConnections()
	rep := reporter.New(reporter.Config{ServerURL: cfg.Server, Token: cfg.Token, Mode: cfg.Mode, AgentVersion: agentVersion, HTTPClient: client, RequireReceipt: true})
	if err = rep.SendHeartbeat(context.Background()); err != nil {
		return fmt.Errorf("已保存配置，心跳验证失败。请保留配置并用 --config 重试：%w", err)
	}
	return nil
}
