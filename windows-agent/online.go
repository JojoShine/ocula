package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"time"
)

const maxZIP = 32 << 20

func (a *agent) approvedPackage(ctx context.Context, pin string) ([]byte, error) {
	digest, err := hex.DecodeString(pin)
	if err != nil || len(digest) != sha256.Size || hex.EncodeToString(digest) != pin {
		return nil, errors.New("请提供独立核对过的 Windows ZIP SHA-256。")
	}
	for {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.cfg.Server+"/api/v1/agents/windows-update", nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Authorization", "Bearer "+a.cfg.Token)
		req.Header.Set("X-Ocula-Sha256", pin)
		res, err := a.client.Do(req)
		if err != nil {
			return nil, errors.New("更新连接失败，请检查网络和控制台证书。")
		}
		if res.StatusCode == http.StatusNoContent {
			res.Body.Close()
			select {
			case <-ctx.Done():
				return nil, errors.New("本机授权窗口已结束。")
			case <-time.After(5 * time.Second):
				continue
			}
		}
		defer res.Body.Close()
		if res.StatusCode != http.StatusOK {
			return nil, errors.New("控制台拒绝更新，请检查节点状态和版本。")
		}
		raw, err := io.ReadAll(io.LimitReader(res.Body, maxZIP+1))
		if err != nil || len(raw) == 0 || len(raw) > maxZIP || sha256.Sum256(raw) != [32]byte(digest) {
			return nil, errors.New("更新包大小或 SHA-256 不符，原服务未变更。")
		}
		return raw, nil
	}
}
